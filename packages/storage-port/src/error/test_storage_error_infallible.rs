//! Unit tests for [`StorageError`] infallible pre-custody, zero-recovery, and post-custody constructors.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    SettlementOutcomeEnvelopeConstructorParamsOverrides, build_settlement_outcome_envelope,
};
use protocol_products::deployment_identity::SingleUseDeploymentIdConstructorParamsOverrides;

use crate::declaration::{
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StorageIdentifier, StorageTableId,
};

use super::interface::{
    StorageDisposition, StorageError, StorageErrorCause, StoragePostCustodyDisposition,
    StoragePreCustodyDisposition, StorageRecoverableRefusalDetail, StorageRefusalDetail,
    StorageZeroRecoveryRefusalDetail,
};
use super::mock::{
    PostCustodyMemberStorageErrorParamsOverrides, PreCustodyMemberStorageErrorParamsOverrides,
    PreCustodyRefusalStorageErrorParamsOverrides, StorageErrorOverrides,
    StorageFailureContextOverrides, StorageUnconsumedInputsOverrides, SyntheticStorageMemberError,
    SyntheticStorageMemberErrorOverrides, ZeroRecoveryRefusalStorageErrorParamsOverrides,
    build_checkpoint_ticket_single_use_input, build_deployment_id_single_use_input,
    build_post_custody_member_storage_error_params, build_pre_custody_member_storage_error_params,
    build_pre_custody_refusal_storage_error_params, build_storage_error,
    build_storage_failure_context, build_storage_unconsumed_inputs,
    build_synthetic_storage_member_error, build_zero_recovery_refusal_storage_error_params,
};

/// Covers: XA-03, BRANCH-STORAGE-ERROR-INFALLIBLE-PRE-CUSTODY-CONSTRUCTORS, BRANCH-STORAGE-ERROR-INFALLIBLE-ZERO-RECOVERY-AND-POST-CUSTODY-CONSTRUCTORS
/// Contract: StorageError::from_pre_custody_member, from_pre_custody_refusal, from_zero_recovery_refusal, and from_post_custody_member construct valid StorageError instances infallibly with exact dispositions, opaque member sources or refusal details, optional contexts, and bounded or empty single-use recovery carriers.
/// Arrange: typed parameter structs built for PreCustodyMemberStorageErrorParams, PreCustodyRefusalStorageErrorParams, ZeroRecoveryRefusalStorageErrorParams, and PostCustodyMemberStorageErrorParams alongside whole expected StorageError fixtures.
/// Act: invoke all four infallible constructors on StorageError, downcast opaque member errors by reference, compare whole outer errors, and extract single-use inputs by move.
/// Assert: each constructed error equals its whole expected StorageError, downcast_member_source recovers the exact SyntheticStorageMemberError on member constructors, pre-custody constructors preserve single-use inputs intact, and zero-recovery plus post-custody constructors carry zero unconsumed single-use inputs.
#[test]
fn storage_error_infallible_constructors_build_pre_custody_zero_recovery_and_post_custody_errors() {
    // Arrange
    let ctx = build_storage_failure_context(StorageFailureContextOverrides::default());
    let pre_member_source =
        build_synthetic_storage_member_error(SyntheticStorageMemberErrorOverrides {
            table_id: Some(StorageTableId::Jobs),
            detail: Some(String::from("pre-custody lock acquisition timeout")),
            ..SyntheticStorageMemberErrorOverrides::default()
        });
    let post_member_source =
        build_synthetic_storage_member_error(SyntheticStorageMemberErrorOverrides {
            table_id: Some(StorageTableId::StateViews),
            detail: Some(String::from("fsync interrupted during commit")),
            ..SyntheticStorageMemberErrorOverrides::default()
        });
    let replay_envelope = build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    );

    let pre_member_params = build_pre_custody_member_storage_error_params(
        PreCustodyMemberStorageErrorParamsOverrides {
            disposition: Some(StoragePreCustodyDisposition::PreEffectFailure),
            member_id: Some(StorageIdentifier::Redb),
            source: Some(Box::new(pre_member_source.clone())),
            context: Some(Some(ctx.clone())),
            unconsumed_single_use_inputs: Some(build_storage_unconsumed_inputs(
                StorageUnconsumedInputsOverrides {
                    inputs: Some(vec![build_checkpoint_ticket_single_use_input(
                        SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
                    )]),
                },
            )),
        },
    );
    let expected_pre_member = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::PreEffectFailure),
        cause: Some(StorageErrorCause::MemberSource {
            member_id: StorageIdentifier::Redb,
            source: Box::new(pre_member_source.clone()),
        }),
        context: Some(Some(ctx.clone())),
        unconsumed_single_use_inputs: Some(vec![build_checkpoint_ticket_single_use_input(
            SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
        )]),
    });

    let pre_refusal_params = build_pre_custody_refusal_storage_error_params(
        PreCustodyRefusalStorageErrorParamsOverrides {
            disposition: Some(StoragePreCustodyDisposition::ValueRefusal),
            detail: Some(StorageRecoverableRefusalDetail::UnselectedIdentifier {
                identifier: StorageIdentifier::Redb,
            }),
            context: Some(Some(ctx.clone())),
            unconsumed_single_use_inputs: Some(build_storage_unconsumed_inputs(
                StorageUnconsumedInputsOverrides {
                    inputs: Some(vec![build_deployment_id_single_use_input(
                        SingleUseDeploymentIdConstructorParamsOverrides::default(),
                    )]),
                },
            )),
        },
    );
    let expected_pre_refusal = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::ValueRefusal),
        cause: Some(StorageErrorCause::RefusalDetail(
            StorageRefusalDetail::UnselectedIdentifier {
                identifier: StorageIdentifier::Redb,
            },
        )),
        context: Some(Some(ctx.clone())),
        unconsumed_single_use_inputs: Some(vec![build_deployment_id_single_use_input(
            SingleUseDeploymentIdConstructorParamsOverrides::default(),
        )]),
    });

    let zero_refusal_params = build_zero_recovery_refusal_storage_error_params(
        ZeroRecoveryRefusalStorageErrorParamsOverrides {
            disposition: Some(StorageDisposition::SettledPostEffectFailure),
            detail: Some(StorageZeroRecoveryRefusalDetail::ReplayedFailure {
                outcome: replay_envelope.clone(),
            }),
            context: Some(Some(ctx.clone())),
        },
    );
    let expected_zero_refusal = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::SettledPostEffectFailure),
        cause: Some(StorageErrorCause::RefusalDetail(
            StorageRefusalDetail::ReplayedFailure {
                outcome: replay_envelope,
            },
        )),
        context: Some(Some(ctx.clone())),
        unconsumed_single_use_inputs: Some(Vec::new()),
    });

    let post_member_params = build_post_custody_member_storage_error_params(
        PostCustodyMemberStorageErrorParamsOverrides {
            disposition: Some(StoragePostCustodyDisposition::AmbiguousInFlightFailure),
            member_id: Some(StorageIdentifier::Redb),
            source: Some(Box::new(post_member_source.clone())),
            context: Some(Some(ctx)),
        },
    );
    let expected_post_member = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::AmbiguousInFlightFailure),
        cause: Some(StorageErrorCause::MemberSource {
            member_id: StorageIdentifier::Redb,
            source: Box::new(post_member_source.clone()),
        }),
        unconsumed_single_use_inputs: Some(Vec::new()),
        ..StorageErrorOverrides::default()
    });

    // Act
    let actual_pre_member = StorageError::from_pre_custody_member(pre_member_params);
    let actual_pre_refusal = StorageError::from_pre_custody_refusal(pre_refusal_params);
    let actual_zero_refusal = StorageError::from_zero_recovery_refusal(zero_refusal_params);
    let actual_post_member = StorageError::from_post_custody_member(post_member_params);

    // Assert
    assert_eq!(actual_pre_member, expected_pre_member);
    assert_eq!(
        actual_pre_member.downcast_member_source::<SyntheticStorageMemberError>(),
        Some(&pre_member_source)
    );
    assert_eq!(
        actual_pre_member.into_unconsumed_inputs(),
        build_storage_unconsumed_inputs(StorageUnconsumedInputsOverrides {
            inputs: Some(vec![build_checkpoint_ticket_single_use_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            )]),
        })
    );

    assert_eq!(actual_pre_refusal, expected_pre_refusal);
    assert_eq!(
        actual_pre_refusal.into_unconsumed_single_use_inputs(),
        vec![build_deployment_id_single_use_input(
            SingleUseDeploymentIdConstructorParamsOverrides::default(),
        )]
    );

    assert_eq!(actual_zero_refusal, expected_zero_refusal);
    assert!(!actual_zero_refusal.has_unconsumed_single_use_inputs());
    assert!(actual_zero_refusal.into_unconsumed_inputs().is_empty());

    assert_eq!(actual_post_member, expected_post_member);
    assert_eq!(
        actual_post_member.downcast_member_source::<SyntheticStorageMemberError>(),
        Some(&post_member_source)
    );
    assert!(!actual_post_member.has_unconsumed_single_use_inputs());
    assert!(
        actual_post_member
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );
} // storage_error_infallible_constructors_build_pre_custody_zero_recovery_and_post_custody_errors
