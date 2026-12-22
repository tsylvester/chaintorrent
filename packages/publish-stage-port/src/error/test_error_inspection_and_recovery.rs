//! Unit tests proving cause inspection, opaque source downcasting, single-use move recovery, outer equality, `PublishStageErrorBuildError` recovery/equality, and thread safety across [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, build_single_use_deployment_id,
};

use crate::declaration::{PublishStageInputSlotRole, PublishStageOperationKind};

use super::interface::{
    PublishStageDisposition, PublishStageError, PublishStageErrorBuildError,
    PublishStageErrorCause, PublishStageErrorDomain, PublishStageErrorValidationError,
    PublishStageFailedCapability, PublishStagePreEffectDisposition,
    PublishStagePreEffectRefusalDetail, PublishStageRecoveryAction, PublishStageRefusalDetail,
    PublishStageSingleUseInput, PublishStageSingleUseInputForm,
};
use super::mock::{
    PreEffectMemberErrorParamsOverrides, PreEffectRefusalErrorParamsOverrides,
    PublishStageErrorBuildErrorPartsOverrides, build_pre_effect_refusal_error_params,
    build_publish_stage_error_build_error_parts, build_publish_stage_member_error,
    build_publish_stage_refusal_error, build_settled_refusal_error_params,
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

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: PC-01, PC-02, PC-03, CR-05, XA-04, BRANCH-ERROR-INSPECT-REFUSAL-CAUSE, BRANCH-ERROR-INSPECT-MEMBER-SOURCE-MATCH, BRANCH-ERROR-INSPECT-MEMBER-SOURCE-MISMATCH
/// Contract: `PublishStageError` exposes refusal details with zero member source on `Refusal`, and exposes opaque member sources with typed `downcast_member_source::<E>` match/mismatch semantics and `Error::source()` on `MemberSource`.
/// Arrange: one refusal-backed `PublishStageError` and one `AlphaMemberError`-backed `PublishStageError`.
/// Act: inspect `refusal_detail`, `has_member_source`, `member_source`, `Error::source`, `downcast_member_source::<AlphaMemberError>`, and `downcast_member_source::<BetaMemberError>` on both errors, and verify `Send + Sync + 'static`.
/// Assert: refusal error returns `Some(detail)` and `None`/`false` for all source accessors; member error returns `None` for refusal detail, `true` for `has_member_source`, `Some` for `member_source`/`Error::source`, `Some(&AlphaMemberError)` on match, and `None` on mismatch.
#[test]
fn error_cause_inspection_and_opaque_member_source_downcasting_match_and_mismatch() {
    // Arrange
    assert_send_sync_static::<PublishStageError>();
    assert_send_sync_static::<PublishStageErrorBuildError>();
    assert_send_sync_static::<PublishStageErrorCause>();
    assert_send_sync_static::<PublishStageSingleUseInput>();
    let refusal_err =
        build_publish_stage_refusal_error(PreEffectRefusalErrorParamsOverrides::default());
    let member_err = build_publish_stage_member_error(
        Box::new(AlphaMemberError {
            detail: "kmac-derivation-fault",
        }),
        PreEffectMemberErrorParamsOverrides::default(),
    );

    // Act
    let refusal_source_ref = refusal_err.member_source();
    let refusal_std_source = refusal_err.source();
    let member_source_display = member_err.member_source().map(ToString::to_string);
    let member_std_source_display = member_err.source().map(ToString::to_string);
    let downcast_hit = member_err.downcast_member_source::<AlphaMemberError>();
    let downcast_miss = member_err.downcast_member_source::<BetaMemberError>();

    // Assert
    assert_eq!(
        refusal_err.refusal_detail(),
        Some(&PublishStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: PublishStageInputSlotRole::DeploymentAllocation,
        })
    );
    assert!(!refusal_err.has_member_source());
    assert!(refusal_source_ref.is_none());
    assert!(refusal_std_source.is_none());
    assert_eq!(
        refusal_err.downcast_member_source::<AlphaMemberError>(),
        None
    );

    assert_eq!(member_err.refusal_detail(), None);
    assert!(member_err.has_member_source());
    assert_eq!(
        member_source_display.as_deref(),
        Some("alpha member error: kmac-derivation-fault")
    );
    assert_eq!(
        member_std_source_display.as_deref(),
        Some("alpha member error: kmac-derivation-fault")
    );
    assert_eq!(
        downcast_hit,
        Some(&AlphaMemberError {
            detail: "kmac-derivation-fault",
        })
    );
    assert_eq!(downcast_miss, None);
} // error_cause_inspection_and_opaque_member_source_downcasting_match_and_mismatch

/// Covers: PC-01, PC-02, PC-03, CR-05, BRANCH-SINGLE-USE-RECOVERY-NON-EMPTY, BRANCH-SINGLE-USE-RECOVERY-EMPTY
/// Contract: `PublishStageError` returns ordered `unconsumed_single_use_input_forms`, exact count, and exact moved `Vec<PublishStageSingleUseInput>` for both non-empty pre-effect errors and empty settled/ambiguous errors.
/// Arrange: a pre-effect error holding two distinct single-use inputs (deployment allocation then canary secret) and a settled error carrying zero single-use inputs.
/// Act: inspect forms and counts on both errors and extract single-use inputs by move via `into_unconsumed_single_use_inputs`.
/// Assert: non-empty error reports count 2, matching ordered forms, and exact constant-time equal moved inputs in order; empty error reports count 0, empty forms, and empty extracted vector.
#[test]
fn single_use_recovery_preserves_order_and_handles_empty_errors() {
    // Arrange
    let canary = *b"RECOVERY_CANARY_SEED_BYTES_32B!!";
    let seed_secret_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: 32,
    };
    let seed_single_use_form = SingleUseFormDescriptor::Unscoped {
        secret_form: seed_secret_form,
    };
    let first = PublishStageSingleUseInput::DeploymentAllocation(build_single_use_deployment_id(
        Default::default(),
    ));
    let second = PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(seed_single_use_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(seed_secret_form),
                    secret_bytes: Some(canary.to_vec()),
                },
            ))),
        },
    ));
    let expected_forms = vec![
        PublishStageSingleUseInputForm::DeploymentAllocation(
            DeploymentIdFormDescriptor::CanonicalBytes64,
        ),
        PublishStageSingleUseInputForm::RawSingleUse(seed_single_use_form),
    ];
    let expected_first = PublishStageSingleUseInput::DeploymentAllocation(
        build_single_use_deployment_id(Default::default()),
    );
    let expected_second = PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(seed_single_use_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(seed_secret_form),
                    secret_bytes: Some(canary.to_vec()),
                },
            ))),
        },
    ));

    let non_empty = PublishStageError::from_pre_effect_refusal(
        build_pre_effect_refusal_error_params(PreEffectRefusalErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(vec![first, second]),
            ..Default::default()
        }),
    );
    let empty = PublishStageError::from_settled_refusal(build_settled_refusal_error_params(
        Default::default(),
    ));

    // Act
    let observed_non_empty_count = non_empty.unconsumed_single_use_input_count();
    let observed_non_empty_forms = non_empty.unconsumed_single_use_input_forms();
    let recovered_non_empty = non_empty.into_unconsumed_single_use_inputs();

    let observed_empty_count = empty.unconsumed_single_use_input_count();
    let observed_empty_forms = empty.unconsumed_single_use_input_forms();
    let recovered_empty = empty.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(observed_non_empty_count, 2);
    assert_eq!(observed_non_empty_forms, expected_forms);
    assert_eq!(recovered_non_empty, vec![expected_first, expected_second]);

    assert_eq!(observed_empty_count, 0);
    assert!(observed_empty_forms.is_empty());
    assert!(recovered_empty.is_empty());
} // single_use_recovery_preserves_order_and_handles_empty_errors

/// Covers: PC-01, CR-05, XA-04, BRANCH-ERROR-OUTER-EQUALITY-REFUSAL, BRANCH-ERROR-OUTER-EQUALITY-MEMBER-SOURCE
/// Contract: `PublishStageError` and `PublishStageErrorCause` implement outer equality over metadata, refusal details, and ordered single-use input forms while ignoring opaque member-source identity and rejecting cross-variant comparisons.
/// Arrange: pairs of refusal-backed errors (matching with distinct secret bytes, differing disposition/operation/failed_capability/recovery_action metadata, differing detail, differing input count, differing input form order), pairs of member-source-backed errors with distinct concrete sources (`AlphaMemberError` vs `BetaMemberError`), and cross-variant cause/error pairs.
/// Act: compare all pairs with `PartialEq::eq` / `PartialEq::ne`.
/// Assert: matching refusal pairs and matching member-source pairs (even with distinct opaque concrete types) compare equal; differing metadata, refusal details, single-use input counts/form order, or cross-variant cause pairs compare unequal.
#[test]
fn outer_equality_compares_refusal_fields_and_ignores_opaque_member_source_identity() {
    // Arrange
    let canary_a = *b"OUTER_EQ_CANARY_ALPHA_32_BYTES!!";
    let canary_b = *b"OUTER_EQ_CANARY_BETA__32_BYTES!!";
    let refusal_one = build_publish_stage_refusal_error(PreEffectRefusalErrorParamsOverrides {
        unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(canary_a.to_vec()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
        )]),
        ..Default::default()
    });
    let refusal_two = build_publish_stage_refusal_error(PreEffectRefusalErrorParamsOverrides {
        unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(canary_b.to_vec()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
        )]),
        ..Default::default()
    });
    let refusal_diff_disposition =
        build_publish_stage_refusal_error(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(PublishStagePreEffectDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(Default::default()),
            )]),
            ..Default::default()
        });
    let refusal_diff_operation =
        build_publish_stage_refusal_error(PreEffectRefusalErrorParamsOverrides {
            operation: Some(PublishStageOperationKind::DerivePublisherKeys),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(Default::default()),
            )]),
            ..Default::default()
        });
    let refusal_diff_capability =
        build_publish_stage_refusal_error(PreEffectRefusalErrorParamsOverrides {
            failed_capability: Some(PublishStageFailedCapability::CatalogPolicyAdmission),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(Default::default()),
            )]),
            ..Default::default()
        });
    let refusal_diff_recovery =
        build_publish_stage_refusal_error(PreEffectRefusalErrorParamsOverrides {
            recovery_action: Some(PublishStageRecoveryAction::ObtainValidPublisherAuthorityProof),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(Default::default()),
            )]),
            ..Default::default()
        });
    let refusal_diff_detail =
        build_publish_stage_refusal_error(PreEffectRefusalErrorParamsOverrides {
            detail: Some(PublishStagePreEffectRefusalDetail::LiveLeaseConflict),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(Default::default()),
            )]),
            ..Default::default()
        });
    let refusal_diff_forms =
        build_publish_stage_refusal_error(PreEffectRefusalErrorParamsOverrides::default());
    let refusal_order_ab =
        build_publish_stage_refusal_error(PreEffectRefusalErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(vec![
                PublishStageSingleUseInput::DeploymentAllocation(build_single_use_deployment_id(
                    Default::default(),
                )),
                PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
                    Default::default(),
                )),
            ]),
            ..Default::default()
        });
    let refusal_order_ba =
        build_publish_stage_refusal_error(PreEffectRefusalErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(vec![
                PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
                    Default::default(),
                )),
                PublishStageSingleUseInput::DeploymentAllocation(build_single_use_deployment_id(
                    Default::default(),
                )),
            ]),
            ..Default::default()
        });
    let member_alpha = build_publish_stage_member_error(
        Box::new(AlphaMemberError { detail: "a" }),
        PreEffectMemberErrorParamsOverrides {
            disposition: Some(PublishStagePreEffectDisposition::ValueRefusal),
            operation: Some(PublishStageOperationKind::PublishDeployment),
            failed_capability: Some(PublishStageFailedCapability::ReceiptValidation),
            recovery_action: Some(PublishStageRecoveryAction::AlignPlanDeclarationAndRetry),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(canary_a.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
        },
    );
    let member_beta = build_publish_stage_member_error(
        Box::new(BetaMemberError { id: 9 }),
        PreEffectMemberErrorParamsOverrides {
            disposition: Some(PublishStagePreEffectDisposition::ValueRefusal),
            operation: Some(PublishStageOperationKind::PublishDeployment),
            failed_capability: Some(PublishStageFailedCapability::ReceiptValidation),
            recovery_action: Some(PublishStageRecoveryAction::AlignPlanDeclarationAndRetry),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(canary_b.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
        },
    );
    let cause_refusal_a =
        PublishStageErrorCause::Refusal(PublishStageRefusalDetail::KeyPayloadMismatch);
    let cause_refusal_b =
        PublishStageErrorCause::Refusal(PublishStageRefusalDetail::LiveLeaseConflict);
    let cause_member_a =
        PublishStageErrorCause::MemberSource(Box::new(AlphaMemberError { detail: "x" }));
    let cause_member_b = PublishStageErrorCause::MemberSource(Box::new(BetaMemberError { id: 1 }));

    // Act
    let eq_refusal = refusal_one == refusal_two;
    let ne_disposition = refusal_one != refusal_diff_disposition;
    let ne_operation = refusal_one != refusal_diff_operation;
    let ne_capability = refusal_one != refusal_diff_capability;
    let ne_recovery = refusal_one != refusal_diff_recovery;
    let ne_detail = refusal_one != refusal_diff_detail;
    let ne_forms = refusal_one != refusal_diff_forms;
    let ne_form_order = refusal_order_ab != refusal_order_ba;
    let eq_member = member_alpha == member_beta;
    let ne_refusal_vs_member = refusal_one != member_alpha;
    let ne_member_vs_refusal = member_alpha != refusal_one;
    let eq_cause_member = cause_member_a == cause_member_b;
    let ne_cause_refusal = cause_refusal_a != cause_refusal_b;
    let ne_cause_refusal_vs_member = cause_refusal_a != cause_member_a;
    let ne_cause_member_vs_refusal = cause_member_a != cause_refusal_a;

    // Assert
    assert!(eq_refusal);
    assert!(ne_disposition);
    assert!(ne_operation);
    assert!(ne_capability);
    assert!(ne_recovery);
    assert!(ne_detail);
    assert!(ne_forms);
    assert!(ne_form_order);
    assert!(eq_member);
    assert!(ne_refusal_vs_member);
    assert!(ne_member_vs_refusal);
    assert!(eq_cause_member);
    assert!(ne_cause_refusal);
    assert!(ne_cause_refusal_vs_member);
    assert!(ne_cause_member_vs_refusal);
} // outer_equality_compares_refusal_fields_and_ignores_opaque_member_source_identity

/// Covers: CR-05, PC-01, PC-02, PC-03, BRANCH-BUILD-ERROR-RECOVERY, BRANCH-BUILD-ERROR-OUTER-EQUALITY
/// Contract: `PublishStageErrorBuildError::from_parts` preserves reason, `Error::source()`, opaque returned source downcasting, moved single-use inputs, `into_parts()`, and outer equality over reason, returned-source presence, and ordered single-use input forms while ignoring opaque source identity.
/// Arrange: build errors constructed via `from_parts` with matching/distinct reasons, `Some`/`None` returned sources of distinct concrete types, and differing single-use input counts and form orders.
/// Act: inspect getters, `Error::source()`, `unconsumed_single_use_input_forms`, `downcast_returned_source`, compare pairs via `PartialEq`, and consume via `into_unconsumed_single_use_inputs` and `into_parts`.
/// Assert: `reason`, `Error::source()`, `has_returned_source`, `unconsumed_single_use_input_forms`, downcast match/mismatch, `into_unconsumed_single_use_inputs`, `into_parts`, and outer equality (including input count and form-order inequality) all satisfy the contract.
#[test]
fn build_error_preserves_recovery_parts_and_implements_outer_equality() {
    // Arrange
    let canary = *b"BUILD_ERR_CANARY_SEED_32_BYTES!!";
    let seed_secret_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: 32,
    };
    let seed_single_use_form = SingleUseFormDescriptor::Unscoped {
        secret_form: seed_secret_form,
    };
    let reason = PublishStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
        disposition: PublishStageDisposition::SettledPostEffectFailure,
        detail_kind: None,
    };
    let build_a = PublishStageErrorBuildError::from_parts(
        build_publish_stage_error_build_error_parts(PublishStageErrorBuildErrorPartsOverrides {
            reason: Some(reason.clone()),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(seed_single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(seed_secret_form),
                            secret_bytes: Some(canary.to_vec()),
                        },
                    ))),
                }),
            )]),
            returned_source: Some(Some(Box::new(AlphaMemberError { detail: "build-a" }))),
        }),
    );
    let build_b = PublishStageErrorBuildError::from_parts(
        build_publish_stage_error_build_error_parts(PublishStageErrorBuildErrorPartsOverrides {
            reason: Some(reason.clone()),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(seed_single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(seed_secret_form),
                            secret_bytes: Some(vec![0x55; 32]),
                        },
                    ))),
                }),
            )]),
            returned_source: Some(Some(Box::new(BetaMemberError { id: 42 }))),
        }),
    );
    let build_no_source = PublishStageErrorBuildError::from_parts(
        build_publish_stage_error_build_error_parts(PublishStageErrorBuildErrorPartsOverrides {
            reason: Some(reason.clone()),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(seed_single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(seed_secret_form),
                            secret_bytes: Some(canary.to_vec()),
                        },
                    ))),
                }),
            )]),
            returned_source: Some(None),
        }),
    );
    let build_diff_reason = PublishStageErrorBuildError::from_parts(
        build_publish_stage_error_build_error_parts(PublishStageErrorBuildErrorPartsOverrides {
            reason: Some(PublishStageErrorValidationError::UnknownIdentifierName {
                domain: PublishStageErrorDomain::Disposition,
                unrecognized_name: String::from("bad"),
            }),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(seed_single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(seed_secret_form),
                            ..Default::default()
                        },
                    ))),
                }),
            )]),
            returned_source: Some(Some(Box::new(AlphaMemberError { detail: "build-a" }))),
        }),
    );
    let build_empty_inputs = PublishStageErrorBuildError::from_parts(
        build_publish_stage_error_build_error_parts(PublishStageErrorBuildErrorPartsOverrides {
            reason: Some(reason.clone()),
            unconsumed_single_use_inputs: Some(Vec::new()),
            returned_source: Some(Some(Box::new(AlphaMemberError { detail: "build-a" }))),
        }),
    );
    let build_order_ab = PublishStageErrorBuildError::from_parts(
        build_publish_stage_error_build_error_parts(PublishStageErrorBuildErrorPartsOverrides {
            reason: Some(reason.clone()),
            unconsumed_single_use_inputs: Some(vec![
                PublishStageSingleUseInput::DeploymentAllocation(build_single_use_deployment_id(
                    Default::default(),
                )),
                PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
                    Default::default(),
                )),
            ]),
            returned_source: Some(Some(Box::new(AlphaMemberError { detail: "build-a" }))),
        }),
    );
    let build_order_ba = PublishStageErrorBuildError::from_parts(
        build_publish_stage_error_build_error_parts(PublishStageErrorBuildErrorPartsOverrides {
            reason: Some(reason.clone()),
            unconsumed_single_use_inputs: Some(vec![
                PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
                    Default::default(),
                )),
                PublishStageSingleUseInput::DeploymentAllocation(build_single_use_deployment_id(
                    Default::default(),
                )),
            ]),
            returned_source: Some(Some(Box::new(AlphaMemberError { detail: "build-a" }))),
        }),
    );

    // Act
    let observed_reason = build_a.reason().clone();
    let build_a_has_source = build_a.has_returned_source();
    let build_no_source_has_source = build_no_source.has_returned_source();
    let source_display = build_a.source().map(ToString::to_string);
    let downcast_hit = build_a
        .downcast_returned_source::<AlphaMemberError>()
        .cloned();
    let downcast_miss = build_a
        .downcast_returned_source::<BetaMemberError>()
        .cloned();
    let eq_same_shape = build_a == build_b;
    let ne_missing_source = build_a != build_no_source;
    let ne_diff_reason = build_a != build_diff_reason;
    let ne_diff_input_count = build_a != build_empty_inputs;
    let ne_diff_input_order = build_order_ab != build_order_ba;
    let forms = build_a.unconsumed_single_use_input_forms();
    let recovered_parts = build_a.into_parts();
    let recovered_inputs_only = build_no_source.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(observed_reason, reason);
    assert!(build_a_has_source);
    assert!(!build_no_source_has_source);
    assert!(eq_same_shape);
    assert!(ne_missing_source);
    assert!(ne_diff_reason);
    assert!(ne_diff_input_count);
    assert!(ne_diff_input_order);
    assert_eq!(source_display, Some(reason.to_string()));
    assert_eq!(downcast_hit, Some(AlphaMemberError { detail: "build-a" }));
    assert_eq!(downcast_miss, None);
    assert_eq!(
        forms,
        vec![PublishStageSingleUseInputForm::RawSingleUse(
            seed_single_use_form
        )]
    );
    assert_eq!(recovered_parts.reason, reason);
    assert_eq!(
        recovered_parts.unconsumed_single_use_inputs,
        vec![PublishStageSingleUseInput::RawSingleUse(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(seed_single_use_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(seed_secret_form),
                        secret_bytes: Some(canary.to_vec()),
                    },
                ))),
            })
        )]
    );
    assert_eq!(
        recovered_parts
            .returned_source
            .as_ref()
            .and_then(|s| s.downcast_ref::<AlphaMemberError>()),
        Some(&AlphaMemberError { detail: "build-a" })
    );
    assert_eq!(
        recovered_inputs_only,
        vec![PublishStageSingleUseInput::RawSingleUse(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(seed_single_use_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(seed_secret_form),
                        secret_bytes: Some(canary.to_vec()),
                    },
                ))),
            })
        )]
    );
} // build_error_preserves_recovery_parts_and_implements_outer_equality
