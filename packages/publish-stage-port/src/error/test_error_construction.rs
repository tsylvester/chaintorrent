//! Unit tests proving all five infallible `PublishStageError` constructors, valid `PublishStageError::try_new` construction, repeated single-use preservation without count cap, and `mock.rs` builders for [`super`].

use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, build_single_use_piece_group_key_product,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, build_single_use_deployment_id,
};

use crate::declaration::{PublishStageInputSlotRole, PublishStageOperationKind};

use super::interface::{
    BoxedMemberError, PublishStageDisposition, PublishStageError, PublishStageErrorCause,
    PublishStageFailedCapability, PublishStagePostEffectDisposition,
    PublishStagePreEffectDisposition, PublishStageRecoveryAction, PublishStageRefusalDetail,
    PublishStageSingleUseInput, PublishStageSingleUseInputForm,
};
use super::mock::{
    AmbiguousLiveLeaseConflictErrorParamsOverrides, PostEffectMemberErrorParamsOverrides,
    PreEffectMemberErrorParamsOverrides, PreEffectRefusalErrorParamsOverrides,
    PublishStageErrorBuildErrorOverrides, PublishStageErrorBuildErrorPartsOverrides,
    PublishStageErrorConstructorParamsOverrides, SettledRefusalErrorParamsOverrides,
    build_ambiguous_live_lease_conflict_error_params, build_post_effect_member_error_params,
    build_pre_effect_member_error_params, build_pre_effect_refusal_error_params,
    build_publish_stage_error_build_error, build_publish_stage_error_build_error_parts,
    build_publish_stage_error_constructor_params, build_publish_stage_member_error,
    build_publish_stage_refusal_error, build_settled_refusal_error_params,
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

/// Covers: PC-01, PC-02, PC-03, CR-05, LC-03, LI-01, XA-04, BRANCH-ERROR-FROM-PRE-EFFECT-REFUSAL, BRANCH-ERROR-FROM-SETTLED-REFUSAL, BRANCH-ERROR-FROM-AMBIGUOUS-LIVE-LEASE-CONFLICT, BRANCH-ERROR-FROM-PRE-EFFECT-MEMBER-SOURCE, BRANCH-ERROR-FROM-POST-EFFECT-MEMBER-SOURCE
/// Contract: all five infallible `PublishStageError` constructors bind the exact widened disposition, metadata, cause, and ordered single-use inputs with zero fallible checks.
/// Arrange: valid parameter bundles for all five infallible constructors, including two repeated-form single-use inputs on the pre-effect constructors.
/// Act: construct all five `PublishStageError` instances and inspect their getters, member-source downcasts, and single-use input counts/forms/extraction.
/// Assert: every constructor preserves exact disposition, operation, capability, recovery action, cause (with exact downcasted member error), and ordered single-use inputs (empty for settled/ambiguous/post-effect).
#[test]
fn infallible_constructors_build_all_five_legal_error_shapes_accurately() {
    // Arrange
    let pre_inputs = vec![
        PublishStageSingleUseInput::PieceGroupKey(build_single_use_piece_group_key_product(
            Default::default(),
        )),
        PublishStageSingleUseInput::PieceGroupKey(build_single_use_piece_group_key_product(
            Default::default(),
        )),
    ];
    let expected_pre_inputs = vec![
        PublishStageSingleUseInput::PieceGroupKey(build_single_use_piece_group_key_product(
            Default::default(),
        )),
        PublishStageSingleUseInput::PieceGroupKey(build_single_use_piece_group_key_product(
            Default::default(),
        )),
    ];
    let expected_pre_forms = vec![
        PublishStageSingleUseInputForm::PieceGroupKey(
            PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        ),
        PublishStageSingleUseInputForm::PieceGroupKey(
            PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        ),
    ];
    let seed_secret_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: 32,
    };
    let seed_single_use_form = SingleUseFormDescriptor::Unscoped {
        secret_form: seed_secret_form,
    };
    let pre_member_inputs = vec![
        PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(seed_single_use_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(seed_secret_form),
                        secret_bytes: Some(vec![0xA1; 32]),
                    },
                ))),
            },
        )),
        PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(seed_single_use_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(seed_secret_form),
                        secret_bytes: Some(vec![0xB2; 32]),
                    },
                ))),
            },
        )),
    ];
    let expected_member_inputs = vec![
        PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(seed_single_use_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(seed_secret_form),
                        secret_bytes: Some(vec![0xA1; 32]),
                    },
                ))),
            },
        )),
        PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(seed_single_use_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(seed_secret_form),
                        secret_bytes: Some(vec![0xB2; 32]),
                    },
                ))),
            },
        )),
    ];
    let expected_member_forms = vec![
        PublishStageSingleUseInputForm::RawSingleUse(seed_single_use_form),
        PublishStageSingleUseInputForm::RawSingleUse(seed_single_use_form),
    ];
    let outcome = build_observed_settlement_outcome(Default::default());
    let pre_source: BoxedMemberError = Box::new(SampleMemberError { code: 101 });
    let post_source: BoxedMemberError = Box::new(SampleMemberError { code: 202 });

    // Act
    let pre_refusal = PublishStageError::from_pre_effect_refusal(
        build_pre_effect_refusal_error_params(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(PublishStagePreEffectDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(pre_inputs),
            ..Default::default()
        }),
    );
    let settled_refusal = PublishStageError::from_settled_refusal(
        build_settled_refusal_error_params(SettledRefusalErrorParamsOverrides::default()),
    );
    let ambiguous_lease = PublishStageError::from_ambiguous_live_lease_conflict(
        build_ambiguous_live_lease_conflict_error_params(
            AmbiguousLiveLeaseConflictErrorParamsOverrides::default(),
        ),
    );
    let pre_member =
        PublishStageError::from_pre_effect_member_source(build_pre_effect_member_error_params(
            pre_source,
            PreEffectMemberErrorParamsOverrides {
                disposition: Some(PublishStagePreEffectDisposition::ValueRefusal),
                unconsumed_single_use_inputs: Some(pre_member_inputs),
                ..Default::default()
            },
        ));
    let post_member =
        PublishStageError::from_post_effect_member_source(build_post_effect_member_error_params(
            post_source,
            PostEffectMemberErrorParamsOverrides {
                disposition: Some(PublishStagePostEffectDisposition::AmbiguousInFlight),
                ..Default::default()
            },
        ));

    // Assert
    assert_eq!(
        pre_refusal.disposition(),
        PublishStageDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_refusal.operation(),
        PublishStageOperationKind::PublishDeployment
    );
    assert_eq!(
        pre_refusal.failed_capability(),
        PublishStageFailedCapability::ReceiptValidation
    );
    assert_eq!(
        pre_refusal.recovery_action(),
        PublishStageRecoveryAction::AlignPlanDeclarationAndRetry
    );
    assert_eq!(
        pre_refusal.refusal_detail(),
        Some(&PublishStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: PublishStageInputSlotRole::DeploymentAllocation,
        })
    );
    assert_eq!(pre_refusal.unconsumed_single_use_input_count(), 2);
    assert_eq!(
        pre_refusal.unconsumed_single_use_input_forms(),
        expected_pre_forms
    );
    assert_eq!(
        pre_refusal.into_unconsumed_single_use_inputs(),
        expected_pre_inputs
    );

    assert_eq!(
        settled_refusal.disposition(),
        PublishStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        settled_refusal.operation(),
        PublishStageOperationKind::PublishDeployment
    );
    assert_eq!(
        settled_refusal.failed_capability(),
        PublishStageFailedCapability::IdempotencyCustody
    );
    assert_eq!(
        settled_refusal.recovery_action(),
        PublishStageRecoveryAction::ReconcileInFlightPublicationLease
    );
    assert_eq!(
        settled_refusal.refusal_detail(),
        Some(&PublishStageRefusalDetail::ReplayedFailure { outcome })
    );
    assert_eq!(settled_refusal.unconsumed_single_use_input_count(), 0);
    assert!(
        settled_refusal
            .unconsumed_single_use_input_forms()
            .is_empty()
    );
    assert!(
        settled_refusal
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );

    assert_eq!(
        ambiguous_lease.disposition(),
        PublishStageDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        ambiguous_lease.operation(),
        PublishStageOperationKind::PublishDeployment
    );
    assert_eq!(
        ambiguous_lease.failed_capability(),
        PublishStageFailedCapability::IdempotencyCustody
    );
    assert_eq!(
        ambiguous_lease.recovery_action(),
        PublishStageRecoveryAction::ReconcileInFlightPublicationLease
    );
    assert_eq!(
        ambiguous_lease.refusal_detail(),
        Some(&PublishStageRefusalDetail::LiveLeaseConflict)
    );
    assert_eq!(ambiguous_lease.unconsumed_single_use_input_count(), 0);
    assert!(
        ambiguous_lease
            .unconsumed_single_use_input_forms()
            .is_empty()
    );
    assert!(
        ambiguous_lease
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );

    assert_eq!(
        pre_member.disposition(),
        PublishStageDisposition::ValueRefusal
    );
    assert_eq!(
        pre_member.operation(),
        PublishStageOperationKind::DerivePublisherKeys
    );
    assert_eq!(
        pre_member.failed_capability(),
        PublishStageFailedCapability::PublisherKeyDerivation
    );
    assert_eq!(
        pre_member.recovery_action(),
        PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate
    );
    assert_eq!(pre_member.refusal_detail(), None);
    assert_eq!(
        pre_member.downcast_member_source::<SampleMemberError>(),
        Some(&SampleMemberError { code: 101 })
    );
    assert_eq!(pre_member.unconsumed_single_use_input_count(), 2);
    assert_eq!(
        pre_member.unconsumed_single_use_input_forms(),
        expected_member_forms
    );
    assert_eq!(
        pre_member.into_unconsumed_single_use_inputs(),
        expected_member_inputs
    );

    assert_eq!(
        post_member.disposition(),
        PublishStageDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        post_member.operation(),
        PublishStageOperationKind::PublishDeployment
    );
    assert_eq!(
        post_member.failed_capability(),
        PublishStageFailedCapability::MetadataAndSidecarRegistration
    );
    assert_eq!(
        post_member.recovery_action(),
        PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate
    );
    assert_eq!(post_member.refusal_detail(), None);
    assert_eq!(
        post_member.downcast_member_source::<SampleMemberError>(),
        Some(&SampleMemberError { code: 202 })
    );
    assert_eq!(post_member.unconsumed_single_use_input_count(), 0);
    assert!(post_member.unconsumed_single_use_input_forms().is_empty());
    assert!(post_member.into_unconsumed_single_use_inputs().is_empty());
} // infallible_constructors_build_all_five_legal_error_shapes_accurately

/// Covers: PC-01, PC-02, PC-03, CR-05, LC-03, LI-01, XA-04, BRANCH-ERROR-TRY-NEW-VALID-REFUSAL, BRANCH-ERROR-TRY-NEW-VALID-MEMBER-SOURCE
/// Contract: `PublishStageError::try_new` admits valid refusal and member-source bundles, preserves repeated and large single-use input vectors verbatim without artificial count caps, and aligns with all `mock.rs` builders.
/// Arrange: valid `try_new` refusal bundle carrying 12 repeated `DeploymentAllocation` inputs, valid `try_new` member-source bundle carrying 2 single-use secret inputs, plus all `mock.rs` builder defaults.
/// Act: build both `try_new` errors and invoke every `mock.rs` builder.
/// Assert: both `try_new` calls succeed with exact metadata, 12 repeated deployment inputs preserved in order with exact `DeploymentAllocation` forms, exact downcasted member source, and all `mock.rs` builders construct valid objects matching their defaults.
#[test]
fn try_new_admits_valid_refusal_and_member_source_without_artificial_input_cap_and_mocks_build_cleanly()
 {
    // Arrange
    let repeated_deployments: Vec<PublishStageSingleUseInput> = (0..12)
        .map(|_| {
            PublishStageSingleUseInput::DeploymentAllocation(build_single_use_deployment_id(
                Default::default(),
            ))
        })
        .collect();
    let expected_deployment_forms = vec![
        PublishStageSingleUseInputForm::DeploymentAllocation(
            DeploymentIdFormDescriptor::CanonicalBytes64,
        );
        12
    ];
    let refusal_params =
        build_publish_stage_error_constructor_params(PublishStageErrorConstructorParamsOverrides {
            disposition: Some(PublishStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(repeated_deployments),
            ..Default::default()
        });
    let member_params =
        build_publish_stage_error_constructor_params(PublishStageErrorConstructorParamsOverrides {
            cause: Some(PublishStageErrorCause::MemberSource(Box::new(
                SampleMemberError { code: 77 },
            ))),
            unconsumed_single_use_inputs: Some(vec![
                PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(vec![0x61; 32]),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                )),
                PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(vec![0x62; 32]),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            ]),
            ..Default::default()
        });

    // Act
    let refusal_err =
        PublishStageError::try_new(refusal_params).expect("valid refusal params construct error");
    let member_err =
        PublishStageError::try_new(member_params).expect("valid member params construct error");
    let mock_pre_refusal =
        build_publish_stage_refusal_error(PreEffectRefusalErrorParamsOverrides::default());
    let mock_pre_member = build_publish_stage_member_error(
        Box::new(SampleMemberError { code: 88 }),
        PreEffectMemberErrorParamsOverrides::default(),
    );
    let mock_settled_params =
        build_settled_refusal_error_params(SettledRefusalErrorParamsOverrides::default());
    let mock_ambiguous_params = build_ambiguous_live_lease_conflict_error_params(
        AmbiguousLiveLeaseConflictErrorParamsOverrides::default(),
    );
    let mock_post_member_params = build_post_effect_member_error_params(
        Box::new(SampleMemberError { code: 99 }),
        PostEffectMemberErrorParamsOverrides::default(),
    );
    let mock_pre_refusal_params =
        build_pre_effect_refusal_error_params(PreEffectRefusalErrorParamsOverrides::default());
    let mock_pre_member_params = build_pre_effect_member_error_params(
        Box::new(SampleMemberError { code: 100 }),
        PreEffectMemberErrorParamsOverrides::default(),
    );
    let mock_parts = build_publish_stage_error_build_error_parts(
        PublishStageErrorBuildErrorPartsOverrides::default(),
    );
    let mock_build_err =
        build_publish_stage_error_build_error(PublishStageErrorBuildErrorOverrides::default());

    // Assert
    assert_eq!(
        refusal_err.disposition(),
        PublishStageDisposition::PreEffectFailure
    );
    assert_eq!(
        refusal_err.operation(),
        PublishStageOperationKind::PublishDeployment
    );
    assert_eq!(
        refusal_err.failed_capability(),
        PublishStageFailedCapability::ReceiptValidation
    );
    assert_eq!(
        refusal_err.recovery_action(),
        PublishStageRecoveryAction::AlignPlanDeclarationAndRetry
    );
    assert_eq!(
        refusal_err.refusal_detail(),
        Some(&PublishStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: PublishStageInputSlotRole::DeploymentAllocation,
        })
    );
    assert_eq!(refusal_err.unconsumed_single_use_input_count(), 12);
    assert_eq!(
        refusal_err.unconsumed_single_use_input_forms(),
        expected_deployment_forms
    );

    assert_eq!(
        member_err.disposition(),
        PublishStageDisposition::ValueRefusal
    );
    assert_eq!(
        member_err.operation(),
        PublishStageOperationKind::PublishDeployment
    );
    assert_eq!(
        member_err.failed_capability(),
        PublishStageFailedCapability::ReceiptValidation
    );
    assert_eq!(
        member_err.recovery_action(),
        PublishStageRecoveryAction::AlignPlanDeclarationAndRetry
    );
    assert_eq!(member_err.refusal_detail(), None);
    assert_eq!(
        member_err.downcast_member_source::<SampleMemberError>(),
        Some(&SampleMemberError { code: 77 })
    );
    assert_eq!(
        member_err.into_unconsumed_single_use_inputs(),
        vec![
            PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(vec![0x61; 32]),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            )),
            PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(vec![0x62; 32]),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            )),
        ]
    );
    assert_eq!(
        mock_pre_refusal,
        PublishStageError::from_pre_effect_refusal(mock_pre_refusal_params)
    );
    assert_eq!(
        mock_pre_member.downcast_member_source::<SampleMemberError>(),
        Some(&SampleMemberError { code: 88 })
    );
    assert_eq!(
        PublishStageError::from_pre_effect_member_source(mock_pre_member_params)
            .downcast_member_source::<SampleMemberError>(),
        Some(&SampleMemberError { code: 100 })
    );
    assert_eq!(
        PublishStageError::from_settled_refusal(mock_settled_params).disposition(),
        PublishStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        PublishStageError::from_ambiguous_live_lease_conflict(mock_ambiguous_params).disposition(),
        PublishStageDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        PublishStageError::from_post_effect_member_source(mock_post_member_params)
            .downcast_member_source::<SampleMemberError>(),
        Some(&SampleMemberError { code: 99 })
    );
    assert_eq!(mock_build_err.reason(), &mock_parts.reason);
} // try_new_admits_valid_refusal_and_member_source_without_artificial_input_cap_and_mocks_build_cleanly
