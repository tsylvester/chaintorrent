//! Unit tests for [`CustodyError::new`], [`CustodyError::try_new`], and metadata inspection.

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::{
    CustodyDeclarationError, CustodyIdentifier, CustodyOperationKind, CustodyOutputSlot,
};

use super::interface::{
    CustodyCause, CustodyDisposition, CustodyError, CustodyErrorConstructionError,
    CustodyErrorSpec, CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusalDetail,
    CustodyRefusalDetailKind, PostCustodyDisposition, PreCustodyDisposition,
    PreCustodyRefusalDetail, ReplayOrClaimRefusalDetail,
};
use super::mock::{
    CustodyErrorConstructorParamsOverrides, CustodyErrorInfallibleParamsOverrides,
    CustodyUnconsumedInputsOverrides, SampleCustodyMemberError, SampleCustodyMemberErrorOverrides,
    build_custody_error, build_custody_error_constructor_params,
    build_custody_error_infallible_params, build_custody_unconsumed_inputs,
    build_opaque_custody_member_error, build_sample_custody_member_error,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-02, IW-04, IW-05, CR-07, XA-04, BRANCH-ERROR-NEW-PRE-CUSTODY-MEMBER-SOURCE, BRANCH-ERROR-NEW-POST-CUSTODY-MEMBER-SOURCE, BRANCH-ERROR-NEW-PRE-CUSTODY-REFUSAL, BRANCH-ERROR-NEW-REPLAY-OR-CLAIM-REFUSAL, BRANCH-ERROR-NEW-POST-CUSTODY-REFUSAL, BRANCH-ERROR-INSPECT-METADATA-AND-REFUSAL-DETAIL
/// Contract: CustodyError::new constructs pointer-sized Send+Sync+'static errors across all five CustodyErrorSpec arms, preserving unconsumed inputs on pre-custody arms and enforcing empty unconsumed inputs on replay/claim and post-custody arms.
/// Arrange: one CustodyErrorInfallibleParams built via build_custody_error_infallible_params for each of the five CustodyErrorSpec variants and whole expected CustodyError instances.
/// Act: construct all five CustodyError instances via CustodyError::new and inspect disposition, context, capability, recovery action, refusal detail/kind, has_member_source, downcast_member_source, and unconsumed_inputs.
/// Assert: every arm equals its whole expected CustodyError, downcasts its opaque member source where present, matches its declared disposition, cause projections, and unconsumed-input state, and CustodyError is pointer-sized and Send + Sync + 'static.
#[test]
fn custody_error_infallible_new_covers_all_five_specs_and_metadata_inspection() {
    // Arrange
    assert_send_sync_static::<CustodyError>();
    assert_eq!(
        std::mem::size_of::<CustodyError>(),
        std::mem::size_of::<usize>()
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let expected_pre_member_source =
        build_sample_custody_member_error(SampleCustodyMemberErrorOverrides::default());
    let expected_post_member_source =
        build_sample_custody_member_error(SampleCustodyMemberErrorOverrides {
            capability: Some(CustodyFailedCapability::InPlaceUpgradeVerification),
            generation: Some(2),
        });

    let pre_member_params =
        build_custody_error_infallible_params(CustodyErrorInfallibleParamsOverrides {
            spec: Some(CustodyErrorSpec::PreCustodyMemberSource {
                disposition: PreCustodyDisposition::PreEffectFailure,
                failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
                recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                source: build_opaque_custody_member_error(
                    SampleCustodyMemberErrorOverrides::default(),
                ),
                unconsumed_inputs: build_custody_unconsumed_inputs(
                    CustodyUnconsumedInputsOverrides {
                        secrets: Some(vec![build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(vec![0x11; 32]),
                                ..Default::default()
                            },
                        )]),
                        single_use_wrappers: Some(vec![build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides::default(),
                        )]),
                        ..Default::default()
                    },
                ),
            }),
            ..Default::default()
        });
    let post_member_params =
        build_custody_error_infallible_params(CustodyErrorInfallibleParamsOverrides {
            operation_kind: Some(Some(CustodyOperationKind::FinalizeVerifiedUpgrade)),
            spec: Some(CustodyErrorSpec::PostCustodyMemberSource {
                disposition: PostCustodyDisposition::AmbiguousInFlight,
                failed_capability: CustodyFailedCapability::InPlaceUpgradeVerification,
                recovery_action: CustodyRecoveryAction::AwaitActiveLeaseOrReconcileByKey,
                source: Box::new(expected_post_member_source),
            }),
            ..Default::default()
        });
    let pre_refusal_params =
        build_custody_error_infallible_params(CustodyErrorInfallibleParamsOverrides {
            member_identifier: Some(None),
            spec: Some(CustodyErrorSpec::PreCustodyRefusal {
                disposition: PreCustodyDisposition::ValueRefusal,
                detail: PreCustodyRefusalDetail::UnselectedIdentifier {
                    identifier: CustodyIdentifier::Keyring,
                },
                unconsumed_inputs: build_custody_unconsumed_inputs(
                    CustodyUnconsumedInputsOverrides {
                        secrets: Some(vec![build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(vec![0x22; 32]),
                                ..Default::default()
                            },
                        )]),
                        single_use_wrappers: Some(vec![build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides::default(),
                        )]),
                        ..Default::default()
                    },
                ),
            }),
            ..Default::default()
        });
    let replay_params =
        build_custody_error_infallible_params(CustodyErrorInfallibleParamsOverrides {
            operation_kind: Some(Some(CustodyOperationKind::StoreErasedRzIssuanceSecret)),
            spec: Some(CustodyErrorSpec::ReplayOrClaimRefusal {
                disposition: PreCustodyDisposition::ValueRefusal,
                detail: ReplayOrClaimRefusalDetail::ReplayedFailure {
                    key,
                    outcome: outcome.clone(),
                },
            }),
            ..Default::default()
        });
    let post_refusal_params =
        build_custody_error_infallible_params(CustodyErrorInfallibleParamsOverrides {
            operation_kind: Some(Some(CustodyOperationKind::VerifyAndStageInPlaceUpgrade)),
            spec: Some(CustodyErrorSpec::PostCustodyRefusal {
                disposition: PostCustodyDisposition::SettledPostEffect,
                detail: PreCustodyRefusalDetail::Declaration(
                    CustodyDeclarationError::EmptyBlobHeaderBytes,
                ),
            }),
            ..Default::default()
        });
    let expected_pre_member = build_custody_error(CustodyErrorConstructorParamsOverrides {
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(vec![0x11; 32]),
                        ..Default::default()
                    },
                )]),
                single_use_wrappers: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                )]),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let expected_post_member = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::AmbiguousInFlightFailure),
        operation_kind: Some(Some(CustodyOperationKind::FinalizeVerifiedUpgrade)),
        cause: Some(CustodyCause::MemberSource {
            failed_capability: CustodyFailedCapability::InPlaceUpgradeVerification,
            recovery_action: CustodyRecoveryAction::AwaitActiveLeaseOrReconcileByKey,
            source: Box::new(expected_post_member_source),
        }),
        ..Default::default()
    });
    let expected_pre_refusal = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        member_identifier: Some(None),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::UnselectedIdentifier {
                identifier: CustodyIdentifier::Keyring,
            },
        )),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(vec![0x22; 32]),
                        ..Default::default()
                    },
                )]),
                single_use_wrappers: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                )]),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let expected_replay = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        operation_kind: Some(Some(CustodyOperationKind::StoreErasedRzIssuanceSecret)),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::ReplayedFailure { key, outcome },
        )),
        ..Default::default()
    });
    let expected_post_refusal = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::SettledPostEffectFailure),
        operation_kind: Some(Some(CustodyOperationKind::VerifyAndStageInPlaceUpgrade)),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::Declaration(CustodyDeclarationError::EmptyBlobHeaderBytes),
        )),
        ..Default::default()
    });

    // Act
    let pre_member = CustodyError::new(pre_member_params);
    let post_member = CustodyError::new(post_member_params);
    let pre_refusal = CustodyError::new(pre_refusal_params);
    let replay = CustodyError::new(replay_params);
    let post_refusal = CustodyError::new(post_refusal_params);

    // Assert
    assert_eq!(pre_member, expected_pre_member);
    assert_eq!(
        pre_member.downcast_member_source::<SampleCustodyMemberError>(),
        Some(&expected_pre_member_source)
    );
    assert_eq!(
        pre_member.disposition(),
        CustodyDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_member.member_identifier(),
        Some(CustodyIdentifier::Keyring)
    );
    assert_eq!(
        pre_member.operation_kind(),
        Some(CustodyOperationKind::ProvisionRootAuthority)
    );
    assert_eq!(
        pre_member.failed_capability(),
        CustodyFailedCapability::WrappingKeyAndUserPresence
    );
    assert_eq!(
        pre_member.recovery_action(),
        CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence
    );
    assert!(pre_member.has_member_source());
    assert!(pre_member.refusal_detail().is_none());
    assert!(pre_member.refusal_detail_kind().is_none());
    assert!(pre_member.has_unconsumed_inputs());
    assert_eq!(pre_member.unconsumed_inputs().secrets().len(), 1);

    assert_eq!(post_member, expected_post_member);
    assert_eq!(
        post_member.disposition(),
        CustodyDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        post_member.downcast_member_source::<SampleCustodyMemberError>(),
        Some(&expected_post_member_source)
    );
    assert!(post_member.has_member_source());
    assert!(!post_member.has_unconsumed_inputs());

    assert_eq!(pre_refusal, expected_pre_refusal);
    assert_eq!(pre_refusal.disposition(), CustodyDisposition::ValueRefusal);
    assert_eq!(pre_refusal.member_identifier(), None);
    assert!(!pre_refusal.has_member_source());
    assert_eq!(
        pre_refusal.refusal_detail(),
        Some(&CustodyRefusalDetail::UnselectedIdentifier {
            identifier: CustodyIdentifier::Keyring,
        })
    );
    assert_eq!(
        pre_refusal.refusal_detail_kind(),
        Some(CustodyRefusalDetailKind::UnselectedIdentifier)
    );
    assert!(pre_refusal.has_unconsumed_inputs());

    assert_eq!(replay, expected_replay);
    assert_eq!(replay.disposition(), CustodyDisposition::ValueRefusal);
    assert_eq!(
        replay.refusal_detail_kind(),
        Some(CustodyRefusalDetailKind::ReplayedFailure)
    );
    assert!(!replay.has_unconsumed_inputs());

    assert_eq!(post_refusal, expected_post_refusal);

    assert_eq!(
        post_refusal.disposition(),
        CustodyDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        post_refusal.refusal_detail_kind(),
        Some(CustodyRefusalDetailKind::Declaration)
    );
    assert!(!post_refusal.has_unconsumed_inputs());
} // custody_error_infallible_new_covers_all_five_specs_and_metadata_inspection

/// Covers: IW-02, CR-07, XA-04, BRANCH-ERROR-TRY-NEW-REFUSE-POST-CUSTODY-UNCONSUMED-INPUTS, BRANCH-ERROR-TRY-NEW-REFUSE-REPLAY-OR-CLAIM-UNCONSUMED-INPUTS, BRANCH-ERROR-TRY-NEW-REFUSE-REPLAY-OR-CLAIM-POST-CUSTODY-DISPOSITION, BRANCH-ERROR-TRY-NEW-ADMITTED
/// Contract: CustodyError::try_new refuses unconsumed inputs on post-custody dispositions, refuses unconsumed inputs on ReplayedFailure/AlreadyClaimedSingleUseOutput, refuses post-custody dispositions on replay/claim refusals, and admits valid combinations.
/// Arrange: constructor params built via build_custody_error_constructor_params exercising all three refusal branches (including both ReplayedFailure and AlreadyClaimedSingleUseOutput) plus a valid pre-custody refusal with unconsumed inputs.
/// Act: call CustodyError::try_new on each parameter set.
/// Assert: each invalid input returns its exact CustodyErrorConstructionError variant and the valid input equals Ok(expected_admitted).
#[test]
fn custody_error_try_new_enforces_disposition_and_replay_invariants() {
    // Arrange
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let claim_detail = CustodyRefusalDetail::AlreadyClaimedSingleUseOutput {
        key,
        output_slot: CustodyOutputSlot::CustodiedMaterialView,
        single_use_form: SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: 32,
            },
        },
    };
    let replay_detail = CustodyRefusalDetail::ReplayedFailure { key, outcome };

    let post_custody_with_inputs =
        build_custody_error_constructor_params(CustodyErrorConstructorParamsOverrides {
            disposition: Some(CustodyDisposition::SettledPostEffectFailure),
            cause: Some(CustodyCause::RefusalDetail(
                CustodyRefusalDetail::UnselectedIdentifier {
                    identifier: CustodyIdentifier::Keyring,
                },
            )),
            unconsumed_inputs: Some(build_custody_unconsumed_inputs(
                CustodyUnconsumedInputsOverrides {
                    secrets: Some(vec![build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(vec![0x10; 32]),
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let replay_with_inputs =
        build_custody_error_constructor_params(CustodyErrorConstructorParamsOverrides {
            disposition: Some(CustodyDisposition::ValueRefusal),
            cause: Some(CustodyCause::RefusalDetail(replay_detail)),
            unconsumed_inputs: Some(build_custody_unconsumed_inputs(
                CustodyUnconsumedInputsOverrides {
                    secrets: Some(vec![build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(vec![0x20; 32]),
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let claim_post_custody =
        build_custody_error_constructor_params(CustodyErrorConstructorParamsOverrides {
            disposition: Some(CustodyDisposition::AmbiguousInFlightFailure),
            cause: Some(CustodyCause::RefusalDetail(claim_detail)),
            ..Default::default()
        });
    let valid_params =
        build_custody_error_constructor_params(CustodyErrorConstructorParamsOverrides {
            cause: Some(CustodyCause::RefusalDetail(
                CustodyRefusalDetail::UnselectedIdentifier {
                    identifier: CustodyIdentifier::Keyring,
                },
            )),
            unconsumed_inputs: Some(build_custody_unconsumed_inputs(
                CustodyUnconsumedInputsOverrides {
                    secrets: Some(vec![build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(vec![0x30; 32]),
                            ..Default::default()
                        },
                    )]),
                    single_use_wrappers: Some(vec![build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides::default(),
                    )]),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let expected_admitted = build_custody_error(CustodyErrorConstructorParamsOverrides {
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::UnselectedIdentifier {
                identifier: CustodyIdentifier::Keyring,
            },
        )),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(vec![0x30; 32]),
                        ..Default::default()
                    },
                )]),
                single_use_wrappers: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                )]),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let post_err = CustodyError::try_new(post_custody_with_inputs);
    let replay_err = CustodyError::try_new(replay_with_inputs);
    let claim_disp_err = CustodyError::try_new(claim_post_custody);
    let admitted = CustodyError::try_new(valid_params);

    // Assert
    assert_eq!(
        post_err,
        Err(
            CustodyErrorConstructionError::UnconsumedInputsForbiddenForPostCustodyDisposition {
                disposition: CustodyDisposition::SettledPostEffectFailure,
            }
        )
    );
    assert_eq!(
        replay_err,
        Err(
            CustodyErrorConstructionError::UnconsumedInputsForbiddenOnReplayOrClaimRefusal {
                detail_kind: CustodyRefusalDetailKind::ReplayedFailure,
            }
        )
    );
    assert_eq!(
        claim_disp_err,
        Err(
            CustodyErrorConstructionError::InvalidDispositionForReplayOrClaimRefusal {
                disposition: CustodyDisposition::AmbiguousInFlightFailure,
                detail_kind: CustodyRefusalDetailKind::AlreadyClaimedSingleUseOutput,
            }
        )
    );
    assert_eq!(admitted, Ok(expected_admitted));
} // custody_error_try_new_enforces_disposition_and_replay_invariants
