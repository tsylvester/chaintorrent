//! Unit tests proving infallible typed [`CredentialStoreError`] constructors of [`super`].

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;

use crate::declaration::{CredentialStoreIdentifier, CredentialStoreOperationKind};

use super::{
    CredentialStoreDisposition, CredentialStoreError, CredentialStoreRefusalDetail,
    PostCustodyCredentialStoreDisposition, PostCustodyMemberErrorParamsOverrides,
    PreEffectCredentialStoreDisposition, PreEffectCredentialStoreRefusalDetail,
    PreEffectMemberErrorParamsOverrides, PreEffectRefusalErrorParamsOverrides,
    ReplayedFailureErrorParamsOverrides, SettledCredentialStoreDisposition,
    SyntheticCredentialStoreMemberError, SyntheticCredentialStoreMemberErrorOverrides,
    build_post_custody_member_error_params, build_pre_effect_member_error_params,
    build_pre_effect_refusal_error_params, build_replayed_failure_error_params,
    build_synthetic_credential_store_member_error,
};

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-NEW-PRE-EFFECT-MEMBER-SOURCE@v2
/// Contract: new_pre_effect_member_source boxes pre-effect disposition, operation, member identifier, opaque source, and unconsumed wrappers inside pointer-sized (< 128 bytes) CredentialStoreError without runtime validation.
/// Arrange: PreEffectMemberErrorParams for ValueRefusal and PreEffectFailure carrying synthetic sources and populated unconsumed wrappers.
/// Act: invoke CredentialStoreError::new_pre_effect_member_source on both parameter bundles and inspect size_of::<CredentialStoreError>().
/// Assert: size_of::<CredentialStoreError>() equals size_of::<usize>() and is < 128, and each error exposes the widened disposition, operation, member identifier, Some opaque source, None refusal_detail, and has_unconsumed_inputs() == true.
#[test]
fn new_pre_effect_member_source_seals_typed_state_and_wrappers() {
    // Arrange
    let params_value = build_pre_effect_member_error_params(PreEffectMemberErrorParamsOverrides {
        disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
        source: Some(Box::new(build_synthetic_credential_store_member_error(
            SyntheticCredentialStoreMemberErrorOverrides {
                label: Some("keychain_acl_refused"),
            },
        ))),
        ..Default::default()
    });
    let params_pre = build_pre_effect_member_error_params(PreEffectMemberErrorParamsOverrides {
        disposition: Some(PreEffectCredentialStoreDisposition::PreEffectFailure),
        operation_kind: Some(CredentialStoreOperationKind::RotateWrappingKey),
        member_identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
        source: Some(Box::new(build_synthetic_credential_store_member_error(
            SyntheticCredentialStoreMemberErrorOverrides {
                label: Some("dpapi_profile_locked"),
            },
        ))),
        ..Default::default()
    });

    // Act
    let err_value = CredentialStoreError::new_pre_effect_member_source(params_value);
    let err_pre = CredentialStoreError::new_pre_effect_member_source(params_pre);
    let error_size = std::mem::size_of::<CredentialStoreError>();

    // Assert
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size < 128);
    assert_eq!(
        err_value.disposition(),
        CredentialStoreDisposition::ValueRefusal
    );
    assert_eq!(
        err_value.operation_kind(),
        CredentialStoreOperationKind::StoreWrappingKey
    );
    assert_eq!(
        err_value.member_identifier(),
        Some(CredentialStoreIdentifier::MacosKeychain)
    );
    assert_eq!(
        err_value.member_source_as::<SyntheticCredentialStoreMemberError>(),
        Some(&SyntheticCredentialStoreMemberError {
            label: "keychain_acl_refused",
        })
    );
    assert_eq!(err_value.refusal_detail(), None);
    assert!(err_value.has_unconsumed_inputs());
    assert_eq!(
        err_pre.disposition(),
        CredentialStoreDisposition::PreEffectFailure
    );
    assert_eq!(
        err_pre.operation_kind(),
        CredentialStoreOperationKind::RotateWrappingKey
    );
    assert_eq!(
        err_pre.member_identifier(),
        Some(CredentialStoreIdentifier::WindowsDpapi)
    );
    assert_eq!(
        err_pre.member_source_as::<SyntheticCredentialStoreMemberError>(),
        Some(&SyntheticCredentialStoreMemberError {
            label: "dpapi_profile_locked",
        })
    );
    assert_eq!(err_pre.refusal_detail(), None);
    assert!(err_pre.has_unconsumed_inputs());
} // new_pre_effect_member_source_seals_typed_state_and_wrappers

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-NEW-POST-CUSTODY-MEMBER-SOURCE@v2
/// Contract: new_post_custody_member_source boxes post-custody disposition, operation, member identifier, and opaque source inside pointer-sized (< 128 bytes) CredentialStoreError with zero unconsumed wrapper storage.
/// Arrange: PostCustodyMemberErrorParams for SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Act: invoke CredentialStoreError::new_post_custody_member_source on both parameter bundles and inspect size_of::<CredentialStoreError>().
/// Assert: size_of::<CredentialStoreError>() equals size_of::<usize>() and is < 128, and each error exposes its widened disposition, operation, member identifier, downcastable opaque source, and has_unconsumed_inputs() == false.
#[test]
fn new_post_custody_member_source_seals_post_custody_state_without_wrappers() {
    // Arrange
    let params_settled =
        build_post_custody_member_error_params(PostCustodyMemberErrorParamsOverrides {
            disposition: Some(PostCustodyCredentialStoreDisposition::SettledPostEffectFailure),
            operation_kind: Some(CredentialStoreOperationKind::FinalizeWrappingKey),
            member_identifier: Some(CredentialStoreIdentifier::LinuxSecretService),
            source: Some(Box::new(build_synthetic_credential_store_member_error(
                SyntheticCredentialStoreMemberErrorOverrides {
                    label: Some("secret_service_settled_err"),
                },
            ))),
        });
    let params_ambiguous =
        build_post_custody_member_error_params(PostCustodyMemberErrorParamsOverrides {
            disposition: Some(PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure),
            operation_kind: Some(CredentialStoreOperationKind::RetireWrappingKey),
            member_identifier: Some(CredentialStoreIdentifier::MacosKeychain),
            source: Some(Box::new(build_synthetic_credential_store_member_error(
                SyntheticCredentialStoreMemberErrorOverrides {
                    label: Some("keychain_ipc_timeout"),
                },
            ))),
        });

    // Act
    let err_settled = CredentialStoreError::new_post_custody_member_source(params_settled);
    let err_ambiguous = CredentialStoreError::new_post_custody_member_source(params_ambiguous);
    let error_size = std::mem::size_of::<CredentialStoreError>();

    // Assert
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size < 128);
    assert_eq!(
        err_settled.disposition(),
        CredentialStoreDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        err_settled.operation_kind(),
        CredentialStoreOperationKind::FinalizeWrappingKey
    );
    assert_eq!(
        err_settled.member_identifier(),
        Some(CredentialStoreIdentifier::LinuxSecretService)
    );
    assert_eq!(
        err_settled.member_source_as::<SyntheticCredentialStoreMemberError>(),
        Some(&SyntheticCredentialStoreMemberError {
            label: "secret_service_settled_err",
        })
    );
    assert!(!err_settled.has_unconsumed_inputs());
    assert_eq!(
        err_ambiguous.disposition(),
        CredentialStoreDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        err_ambiguous.operation_kind(),
        CredentialStoreOperationKind::RetireWrappingKey
    );
    assert_eq!(
        err_ambiguous.member_identifier(),
        Some(CredentialStoreIdentifier::MacosKeychain)
    );
    assert_eq!(
        err_ambiguous.member_source_as::<SyntheticCredentialStoreMemberError>(),
        Some(&SyntheticCredentialStoreMemberError {
            label: "keychain_ipc_timeout",
        })
    );
    assert!(!err_ambiguous.has_unconsumed_inputs());
} // new_post_custody_member_source_seals_post_custody_state_without_wrappers

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-NEW-PRE-EFFECT-REFUSAL@v2
/// Contract: new_pre_effect_refusal widens PreEffectCredentialStoreRefusalDetail into CredentialStoreRefusalDetail and boxes state inside pointer-sized (< 128 bytes) CredentialStoreError retaining unconsumed wrappers for move recovery.
/// Arrange: PreEffectRefusalErrorParams with ValueRefusal, UnselectedIdentifier, and populated unconsumed inputs.
/// Act: invoke CredentialStoreError::new_pre_effect_refusal and inspect size_of::<CredentialStoreError>().
/// Assert: size_of::<CredentialStoreError>() equals size_of::<usize>() and is < 128, and disposition, operation_kind, widened refusal_detail, None member_identifier, and has_unconsumed_inputs() == true match.
#[test]
fn new_pre_effect_refusal_widens_detail_and_preserves_wrappers() {
    // Arrange
    let detail = PreEffectCredentialStoreRefusalDetail::UnselectedIdentifier {
        identifier: CredentialStoreIdentifier::WindowsDpapi,
    };
    let params = build_pre_effect_refusal_error_params(PreEffectRefusalErrorParamsOverrides {
        operation_kind: Some(CredentialStoreOperationKind::LoadWrappingKey),
        detail: Some(detail),
        ..Default::default()
    });

    // Act
    let err = CredentialStoreError::new_pre_effect_refusal(params);
    let error_size = std::mem::size_of::<CredentialStoreError>();

    // Assert
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size < 128);
    assert_eq!(err.disposition(), CredentialStoreDisposition::ValueRefusal);
    assert_eq!(
        err.operation_kind(),
        CredentialStoreOperationKind::LoadWrappingKey
    );
    assert_eq!(err.member_identifier(), None);
    assert_eq!(
        err.refusal_detail(),
        Some(&CredentialStoreRefusalDetail::UnselectedIdentifier {
            identifier: CredentialStoreIdentifier::WindowsDpapi,
        })
    );
    assert!(err.has_unconsumed_inputs());
} // new_pre_effect_refusal_widens_detail_and_preserves_wrappers

/// Covers: IW-04, XA-04@v2, BRANCH-ERROR-NEW-REPLAYED-FAILURE@v2
/// Contract: new_replayed_failure wraps ObservedSettlementOutcome inside CredentialStoreRefusalDetail::ReplayedFailure and boxes state inside pointer-sized (< 128 bytes) CredentialStoreError across every SettledCredentialStoreDisposition with zero unconsumed wrapper storage.
/// Arrange: ReplayedFailureErrorParams for all three SettledCredentialStoreDisposition variants with a built ObservedSettlementOutcome.
/// Act: invoke CredentialStoreError::new_replayed_failure for each settled disposition and inspect size_of::<CredentialStoreError>().
/// Assert: size_of::<CredentialStoreError>() equals size_of::<usize>() and is < 128, and each error exposes its widened disposition, ReplayedFailure carrying the identical outcome, None member_identifier, and has_unconsumed_inputs() == false.
#[test]
fn new_replayed_failure_seals_settled_outcome_without_wrappers() {
    // Arrange
    let outcome = build_observed_settlement_outcome(Default::default());

    // Act
    let errors = SettledCredentialStoreDisposition::ALL.map(|disposition| {
        CredentialStoreError::new_replayed_failure(build_replayed_failure_error_params(
            ReplayedFailureErrorParamsOverrides {
                disposition: Some(disposition),
                operation_kind: Some(CredentialStoreOperationKind::CompensateWrappingKey),
                outcome: Some(outcome.clone()),
            },
        ))
    });
    let error_size = std::mem::size_of::<CredentialStoreError>();

    // Assert
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size < 128);
    let expected_dispositions = [
        CredentialStoreDisposition::ValueRefusal,
        CredentialStoreDisposition::PreEffectFailure,
        CredentialStoreDisposition::SettledPostEffectFailure,
    ];
    for (err, expected_disposition) in errors.iter().zip(expected_dispositions) {
        assert_eq!(err.disposition(), expected_disposition);
        assert_eq!(
            err.operation_kind(),
            CredentialStoreOperationKind::CompensateWrappingKey
        );
        assert_eq!(err.member_identifier(), None);
        assert_eq!(
            err.refusal_detail(),
            Some(&CredentialStoreRefusalDetail::ReplayedFailure {
                outcome: outcome.clone(),
            })
        );
        assert!(!err.has_unconsumed_inputs());
    }
} // new_replayed_failure_seals_settled_outcome_without_wrappers
