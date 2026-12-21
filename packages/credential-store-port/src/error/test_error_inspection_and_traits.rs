//! Unit tests proving [`CredentialStoreError`] inspection, recovery-action mapping, opaque member-source downcasting, and consuming unconsumed-input recovery of [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use boundary_wrappers::secret_wrapper::{
    SecretWrapper, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WrappingKeyWidthClass,
};

use super::{
    CredentialStoreCauseView, CredentialStoreDisposition, CredentialStoreError,
    CredentialStoreReceiptFormMismatch, CredentialStoreRecoveryAction,
    CredentialStoreRefusalDetail, CredentialStoreUnconsumedInputs,
    CredentialStoreUnconsumedInputsOverrides, PostCustodyCredentialStoreDisposition,
    PostCustodyMemberErrorParamsOverrides, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectMemberErrorParamsOverrides,
    PreEffectRefusalErrorParamsOverrides, ReplayedFailureErrorParamsOverrides,
    SettledCredentialStoreDisposition, SyntheticCredentialStoreMemberError,
    SyntheticCredentialStoreMemberErrorOverrides, build_credential_store_unconsumed_inputs,
    build_post_custody_member_credential_store_error,
    build_pre_effect_member_credential_store_error,
    build_pre_effect_refusal_credential_store_error, build_replayed_failure_credential_store_error,
    build_synthetic_credential_store_member_error,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct AlternateMemberError {
    code: u16,
}

impl std::fmt::Display for AlternateMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "alternate_member_error({})", self.code)
    }
}

impl Error for AlternateMemberError {}

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-INSPECT-CAUSE-AND-CONTEXT@v2
/// Contract: CredentialStoreError accessors borrow &*self.state across all four boxed private state arms and project exact disposition, operation_kind, member_identifier, cause view, refusal_detail, and unconsumed wrapper form descriptors while remaining pointer-sized (< 128 bytes).
/// Arrange: one built CredentialStoreError for each of the four boxed private arms (pre-effect member, post-custody member, pre-effect refusal, replayed failure).
/// Act: measure size_of::<CredentialStoreError>() and query disposition, operation_kind, member_identifier, cause, refusal_detail, has_unconsumed_inputs, unconsumed_single_use_form, and unconsumed_secret_form on all four errors.
/// Assert: size_of::<CredentialStoreError>() equals size_of::<usize>() and is < 128, and every accessor matches the exact non-secret metadata and borrowed cause view for its arm.
#[test]
fn inspect_cause_and_context_projects_all_four_arms() {
    // Arrange
    let pre_member = build_pre_effect_member_credential_store_error(
        PreEffectMemberErrorParamsOverrides::default(),
    );
    let post_member = build_post_custody_member_credential_store_error(
        PostCustodyMemberErrorParamsOverrides::default(),
    );
    let pre_refusal = build_pre_effect_refusal_credential_store_error(
        PreEffectRefusalErrorParamsOverrides::default(),
    );
    let replayed = build_replayed_failure_credential_store_error(
        ReplayedFailureErrorParamsOverrides::default(),
    );
    let expected_pre_refusal_detail = CredentialStoreRefusalDetail::ReceiptFormRefusal {
        mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
            received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
    };
    let expected_replayed_detail = CredentialStoreRefusalDetail::ReplayedFailure {
        outcome: build_observed_settlement_outcome(Default::default()),
    };

    // Act
    let error_size = std::mem::size_of::<CredentialStoreError>();
    let pre_member_cause_is_member = matches!(
        pre_member.cause(),
        CredentialStoreCauseView::MemberSource {
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            ..
        }
    );
    let post_member_cause_is_member = matches!(
        post_member.cause(),
        CredentialStoreCauseView::MemberSource {
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            ..
        }
    );
    let pre_refusal_cause_detail = match pre_refusal.cause() {
        CredentialStoreCauseView::RefusalDetail(detail) => Some(detail),
        CredentialStoreCauseView::MemberSource { .. } => None,
    };
    let replayed_cause_detail = match replayed.cause() {
        CredentialStoreCauseView::RefusalDetail(detail) => Some(detail),
        CredentialStoreCauseView::MemberSource { .. } => None,
    };

    // Assert
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size < 128);
    assert!(pre_member_cause_is_member);
    assert_eq!(
        pre_member.disposition(),
        CredentialStoreDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_member.operation_kind(),
        CredentialStoreOperationKind::StoreWrappingKey
    );
    assert_eq!(
        pre_member.member_identifier(),
        Some(CredentialStoreIdentifier::MacosKeychain)
    );
    assert_eq!(pre_member.refusal_detail(), None);
    assert!(pre_member.has_unconsumed_inputs());
    assert_eq!(
        pre_member.unconsumed_single_use_form(),
        Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor())
    );
    assert_eq!(
        pre_member.unconsumed_secret_form(),
        Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor())
    );

    assert!(post_member_cause_is_member);
    assert_eq!(
        post_member.disposition(),
        CredentialStoreDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        post_member.operation_kind(),
        CredentialStoreOperationKind::RotateWrappingKey
    );
    assert_eq!(
        post_member.member_identifier(),
        Some(CredentialStoreIdentifier::MacosKeychain)
    );
    assert_eq!(post_member.refusal_detail(), None);
    assert!(!post_member.has_unconsumed_inputs());
    assert_eq!(post_member.unconsumed_single_use_form(), None);
    assert_eq!(post_member.unconsumed_secret_form(), None);

    assert_eq!(pre_refusal_cause_detail, Some(&expected_pre_refusal_detail));
    assert_eq!(
        pre_refusal.disposition(),
        CredentialStoreDisposition::ValueRefusal
    );
    assert_eq!(
        pre_refusal.operation_kind(),
        CredentialStoreOperationKind::StoreWrappingKey
    );
    assert_eq!(pre_refusal.member_identifier(), None);
    assert_eq!(
        pre_refusal.refusal_detail(),
        Some(&expected_pre_refusal_detail)
    );
    assert!(pre_refusal.has_unconsumed_inputs());
    assert_eq!(
        pre_refusal.unconsumed_single_use_form(),
        Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor())
    );
    assert_eq!(
        pre_refusal.unconsumed_secret_form(),
        Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor())
    );

    assert_eq!(replayed_cause_detail, Some(&expected_replayed_detail));
    assert_eq!(
        replayed.disposition(),
        CredentialStoreDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        replayed.operation_kind(),
        CredentialStoreOperationKind::RotateWrappingKey
    );
    assert_eq!(replayed.member_identifier(), None);
    assert_eq!(replayed.refusal_detail(), Some(&expected_replayed_detail));
    assert!(!replayed.has_unconsumed_inputs());
    assert_eq!(replayed.unconsumed_single_use_form(), None);
    assert_eq!(replayed.unconsumed_secret_form(), None);
} // inspect_cause_and_context_projects_all_four_arms

/// Covers: IW-04, XA-04@v2, BRANCH-ERROR-RECOVERY-ACTION-MAPPING
/// Contract: recovery_action() maps every state arm, disposition, and refusal detail to its deterministic safe CredentialStoreRecoveryAction.
/// Arrange: exhaustive matrix of pre-effect member errors, post-custody member errors, pre-effect refusal details across both pre-effect dispositions, and replayed failures across all three settled dispositions.
/// Act: evaluate recovery_action() on every case in the matrix.
/// Assert: every case produces its exact expected CredentialStoreRecoveryAction.
#[test]
fn recovery_action_maps_every_arm_and_refusal_detail_deterministically() {
    // Arrange
    let pre_member_value =
        build_pre_effect_member_credential_store_error(PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
            ..Default::default()
        });
    let pre_member_pre =
        build_pre_effect_member_credential_store_error(PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectCredentialStoreDisposition::PreEffectFailure),
            ..Default::default()
        });
    let post_member_settled =
        build_post_custody_member_credential_store_error(PostCustodyMemberErrorParamsOverrides {
            disposition: Some(PostCustodyCredentialStoreDisposition::SettledPostEffectFailure),
            ..Default::default()
        });
    let post_member_ambiguous =
        build_post_custody_member_credential_store_error(PostCustodyMemberErrorParamsOverrides {
            disposition: Some(PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure),
            ..Default::default()
        });
    let pre_refusal_cases = [
        (
            PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                    received_form: PrincipalIdFormDescriptor::EvmBytes20,
                },
            },
            CredentialStoreRecoveryAction::InspectInputsWithoutSideEffect,
        ),
        (
            PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
            CredentialStoreRecoveryAction::InspectInputsWithoutSideEffect,
        ),
        (
            PreEffectCredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput,
            CredentialStoreRecoveryAction::InspectInputsWithoutSideEffect,
        ),
        (
            PreEffectCredentialStoreRefusalDetail::UnselectedIdentifier {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
            },
            CredentialStoreRecoveryAction::VerifyKeystoreAvailability,
        ),
        (
            PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
            CredentialStoreRecoveryAction::VerifyKeystoreAvailability,
        ),
    ];

    // Act
    let member_actions = [
        pre_member_value.recovery_action(),
        pre_member_pre.recovery_action(),
        post_member_settled.recovery_action(),
        post_member_ambiguous.recovery_action(),
    ];
    let mut pre_refusal_results = Vec::new();
    for disposition in PreEffectCredentialStoreDisposition::ALL {
        for (detail, expected_action) in pre_refusal_cases {
            let err = build_pre_effect_refusal_credential_store_error(
                PreEffectRefusalErrorParamsOverrides {
                    disposition: Some(disposition),
                    detail: Some(detail),
                    ..Default::default()
                },
            );
            pre_refusal_results.push((err.recovery_action(), expected_action));
        }
    }
    let replayed_actions = SettledCredentialStoreDisposition::ALL.map(|disposition| {
        build_replayed_failure_credential_store_error(ReplayedFailureErrorParamsOverrides {
            disposition: Some(disposition),
            ..Default::default()
        })
        .recovery_action()
    });

    // Assert
    assert_eq!(
        member_actions,
        [
            CredentialStoreRecoveryAction::InspectInputsWithoutSideEffect,
            CredentialStoreRecoveryAction::VerifyKeystoreAvailability,
            CredentialStoreRecoveryAction::InspectSettlementOrCompensateSaga,
            CredentialStoreRecoveryAction::ReconcileLapsedLease,
        ]
    );
    for (actual, expected) in pre_refusal_results {
        assert_eq!(actual, expected);
    }
    assert_eq!(
        replayed_actions,
        [CredentialStoreRecoveryAction::InspectSettlementOrCompensateSaga; 3]
    );
} // recovery_action_maps_every_arm_and_refusal_detail_deterministically

/// Covers: IW-04, XA-04@v2, BRANCH-ERROR-MEMBER-SOURCE-DOWNCAST-HIT
/// Contract: member_source, Error::source, and member_source_as::<E> recover the exact concrete member error by reference across pre-effect and post-custody MemberSource arms.
/// Arrange: pre-effect and post-custody CredentialStoreError instances carrying distinct SyntheticCredentialStoreMemberError values.
/// Act: invoke member_source(), Error::source(), and member_source_as::<SyntheticCredentialStoreMemberError>() on both errors.
/// Assert: member_source and Error::source return Some and member_source_as recovers the exact equal member errors.
#[test]
fn member_source_downcast_hits_matching_concrete_type() {
    // Arrange
    let expected_pre = build_synthetic_credential_store_member_error(
        SyntheticCredentialStoreMemberErrorOverrides {
            label: Some("pre_keychain_locked"),
        },
    );
    let expected_post = build_synthetic_credential_store_member_error(
        SyntheticCredentialStoreMemberErrorOverrides {
            label: Some("post_keychain_aborted"),
        },
    );
    let err_pre =
        build_pre_effect_member_credential_store_error(PreEffectMemberErrorParamsOverrides {
            source: Some(Box::new(expected_pre.clone())),
            ..Default::default()
        });
    let err_post =
        build_post_custody_member_credential_store_error(PostCustodyMemberErrorParamsOverrides {
            source: Some(Box::new(expected_post.clone())),
            ..Default::default()
        });

    // Act
    let pre_borrowed = err_pre.member_source().map(ToString::to_string);
    let pre_std_source = err_pre.source().map(ToString::to_string);
    let pre_downcast = err_pre.member_source_as::<SyntheticCredentialStoreMemberError>();
    let post_borrowed = err_post.member_source().map(ToString::to_string);
    let post_std_source = err_post.source().map(ToString::to_string);
    let post_downcast = err_post.member_source_as::<SyntheticCredentialStoreMemberError>();

    // Assert
    assert_eq!(pre_borrowed, Some(expected_pre.to_string()));
    assert_eq!(pre_std_source, Some(expected_pre.to_string()));
    assert_eq!(pre_downcast, Some(&expected_pre));
    assert_eq!(post_borrowed, Some(expected_post.to_string()));
    assert_eq!(post_std_source, Some(expected_post.to_string()));
    assert_eq!(post_downcast, Some(&expected_post));
} // member_source_downcast_hits_matching_concrete_type

/// Covers: IW-04, XA-04@v2, BRANCH-ERROR-MEMBER-SOURCE-DOWNCAST-WRONG-TYPE
/// Contract: member_source_as::<OtherError> returns None when the boxed opaque source has a different concrete type while member_source and Error::source still return Some.
/// Arrange: pre-effect MemberSource CredentialStoreError carrying SyntheticCredentialStoreMemberError.
/// Act: invoke member_source(), Error::source(), and member_source_as::<AlternateMemberError>().
/// Assert: member_source_as::<AlternateMemberError>() returns None while member_source() and Error::source() return Some.
#[test]
fn member_source_downcast_returns_none_for_wrong_concrete_type() {
    // Arrange
    let err = build_pre_effect_member_credential_store_error(
        PreEffectMemberErrorParamsOverrides::default(),
    );

    // Act
    let wrong_downcast = err.member_source_as::<AlternateMemberError>();
    let has_borrowed = err.member_source().is_some();
    let has_std_source = err.source().is_some();

    // Assert
    assert_eq!(wrong_downcast, None);
    assert!(has_borrowed);
    assert!(has_std_source);
} // member_source_downcast_returns_none_for_wrong_concrete_type

/// Covers: IW-04, XA-04@v2, BRANCH-ERROR-MEMBER-SOURCE-NONE-ON-REFUSAL-DETAIL
/// Contract: PreEffectRefusal and ReplayedFailure arms return None from member_source, Error::source, and member_source_as.
/// Arrange: built PreEffectRefusal and ReplayedFailure CredentialStoreError instances.
/// Act: invoke member_source(), Error::source(), and member_source_as::<SyntheticCredentialStoreMemberError>() on both.
/// Assert: all six queries return None.
#[test]
fn refusal_detail_arms_report_no_member_source() {
    // Arrange
    let pre_refusal = build_pre_effect_refusal_credential_store_error(
        PreEffectRefusalErrorParamsOverrides::default(),
    );
    let replayed = build_replayed_failure_credential_store_error(
        ReplayedFailureErrorParamsOverrides::default(),
    );

    // Act
    let pre_results = (
        pre_refusal.member_source().is_none(),
        pre_refusal.source().is_none(),
        pre_refusal
            .member_source_as::<SyntheticCredentialStoreMemberError>()
            .is_none(),
    );
    let replayed_results = (
        replayed.member_source().is_none(),
        replayed.source().is_none(),
        replayed
            .member_source_as::<SyntheticCredentialStoreMemberError>()
            .is_none(),
    );

    // Assert
    assert_eq!(pre_results, (true, true, true));
    assert_eq!(replayed_results, (true, true, true));
} // refusal_detail_arms_report_no_member_source

/// Covers: IW-04, CR-07, BRANCH-ERROR-INTO-UNCONSUMED-PRE-EFFECT@v2
/// Contract: into_unconsumed_inputs unboxes *self.state from Box<CredentialStoreErrorState> and moves out the caller's unconsumed SingleUseWrapper and SecretWrapper intact on both PreEffectMemberSource and PreEffectRefusal arms.
/// Arrange: a PreEffectMemberSource error and a PreEffectRefusal error each holding distinct known wrapping-key bytes in single_use_wrapping_key and secret_material.
/// Act: consume both errors via into_unconsumed_inputs().
/// Assert: extracted bundles equal the original wrappers and expose the exact preserved secret bytes.
#[test]
fn into_unconsumed_inputs_moves_wrappers_out_on_pre_effect_arms() {
    // Arrange
    let err_member =
        build_pre_effect_member_credential_store_error(PreEffectMemberErrorParamsOverrides {
            unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides {
                    single_use_wrapping_key: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
                            ),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                                    ),
                                    secret_bytes: Some(vec![0xA1_u8; 32]),
                                },
                            ))),
                        },
                    ))),
                    secret_material: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                            ),
                            secret_bytes: Some(vec![0xB2_u8; 32]),
                        },
                    ))),
                },
            )),
            ..Default::default()
        });
    let err_refusal =
        build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
            unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides {
                    single_use_wrapping_key: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrappingKeyWidthClass::Bits512.single_use_form_descriptor(),
                            ),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        WrappingKeyWidthClass::Bits512.secret_form_descriptor(),
                                    ),
                                    secret_bytes: Some(vec![0xC3_u8; 64]),
                                },
                            ))),
                        },
                    ))),
                    secret_material: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrappingKeyWidthClass::Bits512.secret_form_descriptor(),
                            ),
                            secret_bytes: Some(vec![0xD4_u8; 64]),
                        },
                    ))),
                },
            )),
            ..Default::default()
        });

    // Act
    let recovered_member = err_member.into_unconsumed_inputs();
    let recovered_refusal = err_refusal.into_unconsumed_inputs();

    // Assert
    let expected_member_bundle =
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
            single_use_wrapping_key: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(
                        WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
                    ),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                            ),
                            secret_bytes: Some(vec![0xA1_u8; 32]),
                        },
                    ))),
                },
            ))),
            secret_material: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                    secret_bytes: Some(vec![0xB2_u8; 32]),
                },
            ))),
        });
    let expected_refusal_bundle =
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
            single_use_wrapping_key: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(
                        WrappingKeyWidthClass::Bits512.single_use_form_descriptor(),
                    ),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrappingKeyWidthClass::Bits512.secret_form_descriptor(),
                            ),
                            secret_bytes: Some(vec![0xC3_u8; 64]),
                        },
                    ))),
                },
            ))),
            secret_material: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits512.secret_form_descriptor()),
                    secret_bytes: Some(vec![0xD4_u8; 64]),
                },
            ))),
        });
    assert_eq!(recovered_member, expected_member_bundle);
    assert_eq!(recovered_refusal, expected_refusal_bundle);
    assert_eq!(
        recovered_member
            .single_use_wrapping_key
            .as_ref()
            .map(SingleUseWrapper::expose_secret_bytes),
        Some([0xA1_u8; 32].as_slice())
    );
    assert_eq!(
        recovered_member
            .secret_material
            .as_ref()
            .map(SecretWrapper::expose_secret_bytes),
        Some([0xB2_u8; 32].as_slice())
    );
    assert_eq!(
        recovered_refusal
            .single_use_wrapping_key
            .as_ref()
            .map(SingleUseWrapper::expose_secret_bytes),
        Some([0xC3_u8; 64].as_slice())
    );
    assert_eq!(
        recovered_refusal
            .secret_material
            .as_ref()
            .map(SecretWrapper::expose_secret_bytes),
        Some([0xD4_u8; 64].as_slice())
    );
} // into_unconsumed_inputs_moves_wrappers_out_on_pre_effect_arms

/// Covers: IW-04, CR-07, BRANCH-ERROR-INTO-UNCONSUMED-EMPTY-ON-POST-CUSTODY-OR-REPLAY@v2
/// Contract: into_unconsumed_inputs unboxes and drops *self.state from Box<CredentialStoreErrorState> and returns CredentialStoreUnconsumedInputs::empty() on PostCustodyMemberSource and ReplayedFailure arms.
/// Arrange: built PostCustodyMemberSource and ReplayedFailure CredentialStoreError instances.
/// Act: consume both errors via into_unconsumed_inputs().
/// Assert: both return empty bundles with single_use_wrapping_key == None and secret_material == None.
#[test]
fn into_unconsumed_inputs_returns_empty_on_post_custody_and_replay_arms() {
    // Arrange
    let post_member = build_post_custody_member_credential_store_error(
        PostCustodyMemberErrorParamsOverrides::default(),
    );
    let replayed = build_replayed_failure_credential_store_error(
        ReplayedFailureErrorParamsOverrides::default(),
    );

    // Act
    let post_recovered = post_member.into_unconsumed_inputs();
    let replayed_recovered = replayed.into_unconsumed_inputs();

    // Assert
    assert!(post_recovered.is_empty());
    assert_eq!(post_recovered, CredentialStoreUnconsumedInputs::empty());
    assert!(replayed_recovered.is_empty());
    assert_eq!(replayed_recovered, CredentialStoreUnconsumedInputs::empty());
} // into_unconsumed_inputs_returns_empty_on_post_custody_and_replay_arms
