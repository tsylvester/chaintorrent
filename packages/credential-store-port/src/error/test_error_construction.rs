//! Unit tests proving infallible and fallible [`CredentialStoreError`] construction and [`CredentialStoreErrorValidationError`] formatting and source behavior of [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{CredentialStoreIdentifier, CredentialStoreOperationKind};

use super::{
    CredentialStoreCauseInput, CredentialStoreDisposition, CredentialStoreError,
    CredentialStoreErrorConstructorParamsOverrides, CredentialStoreErrorValidationError,
    CredentialStoreReceiptFormMismatch, CredentialStoreRefusalDetail,
    PostCustodyCredentialStoreDisposition, PostCustodyMemberErrorParamsOverrides,
    PreEffectCredentialStoreDisposition, PreEffectCredentialStoreRefusalDetail,
    PreEffectMemberErrorParamsOverrides, PreEffectRefusalErrorParamsOverrides,
    ReplayedFailureErrorParamsOverrides, SettledCredentialStoreDisposition,
    SyntheticCredentialStoreMemberError, SyntheticCredentialStoreMemberErrorOverrides,
    build_credential_store_error_constructor_params, build_credential_store_unconsumed_inputs,
    build_post_custody_member_credential_store_error, build_post_custody_member_error_params,
    build_pre_effect_member_credential_store_error, build_pre_effect_member_error_params,
    build_pre_effect_refusal_credential_store_error, build_pre_effect_refusal_error_params,
    build_replayed_failure_credential_store_error, build_replayed_failure_error_params,
    build_synthetic_credential_store_member_error,
};

/// Covers: IW-04, CR-07, BRANCH-ERROR-NEW-PRE-EFFECT-MEMBER-SOURCE
/// Contract: new_pre_effect_member_source seals pre-effect disposition, operation, member identifier, opaque source, and unconsumed wrappers without runtime validation.
/// Arrange: PreEffectMemberErrorParams for ValueRefusal and PreEffectFailure carrying synthetic sources and populated unconsumed wrappers.
/// Act: invoke CredentialStoreError::new_pre_effect_member_source on both parameter bundles.
/// Assert: each error exposes the widened disposition, operation, member identifier, Some opaque source, None refusal_detail, and has_unconsumed_inputs() == true.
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

    // Assert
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

/// Covers: IW-04, CR-07, BRANCH-ERROR-NEW-POST-CUSTODY-MEMBER-SOURCE
/// Contract: new_post_custody_member_source seals post-custody disposition, operation, member identifier, and opaque source with zero unconsumed wrapper storage.
/// Arrange: PostCustodyMemberErrorParams for SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Act: invoke CredentialStoreError::new_post_custody_member_source on both parameter bundles.
/// Assert: each error exposes its widened disposition, operation, member identifier, downcastable opaque source, and has_unconsumed_inputs() == false.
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

    // Assert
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

/// Covers: IW-04, CR-07, BRANCH-ERROR-NEW-PRE-EFFECT-REFUSAL
/// Contract: new_pre_effect_refusal widens PreEffectCredentialStoreRefusalDetail into CredentialStoreRefusalDetail and retains unconsumed wrappers for move recovery.
/// Arrange: PreEffectRefusalErrorParams with ValueRefusal, UnselectedIdentifier, and populated unconsumed inputs.
/// Act: invoke CredentialStoreError::new_pre_effect_refusal.
/// Assert: disposition, operation_kind, widened refusal_detail, None member_identifier, and has_unconsumed_inputs() == true match.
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

    // Assert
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

/// Covers: IW-04, XA-04, BRANCH-ERROR-NEW-REPLAYED-FAILURE
/// Contract: new_replayed_failure wraps ObservedSettlementOutcome inside CredentialStoreRefusalDetail::ReplayedFailure across every SettledCredentialStoreDisposition with zero unconsumed wrapper storage.
/// Arrange: ReplayedFailureErrorParams for all three SettledCredentialStoreDisposition variants with a built ObservedSettlementOutcome.
/// Act: invoke CredentialStoreError::new_replayed_failure for each settled disposition.
/// Assert: each error exposes its widened disposition, ReplayedFailure carrying the identical outcome, None member_identifier, and has_unconsumed_inputs() == false.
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

    // Assert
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

/// Covers: IW-04, CR-07, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-UNCONSUMED-REFUSED
/// Contract: try_new refuses non-empty unconsumed_inputs on SettledPostEffectFailure or AmbiguousInFlightFailure, dropping wrappers and returning UnconsumedInputsOnPostCustodyDisposition.
/// Arrange: CredentialStoreErrorConstructorParams pairing SettledPostEffectFailure and AmbiguousInFlightFailure with non-empty unconsumed_inputs across member-source, pre-effect refusal, and replayed causes.
/// Act: invoke CredentialStoreError::try_new on each invalid parameter bundle.
/// Assert: every call returns Err(UnconsumedInputsOnPostCustodyDisposition { disposition }).
#[test]
fn try_new_refuses_unconsumed_inputs_on_post_custody_dispositions() {
    // Arrange
    let cases = [
        (
            CredentialStoreDisposition::SettledPostEffectFailure,
            CredentialStoreCauseInput::MemberSource {
                member_identifier: CredentialStoreIdentifier::MacosKeychain,
                source: Box::new(build_synthetic_credential_store_member_error(
                    Default::default(),
                )),
            },
        ),
        (
            CredentialStoreDisposition::AmbiguousInFlightFailure,
            CredentialStoreCauseInput::RefusalDetail(
                CredentialStoreRefusalDetail::LiveLeaseConflict,
            ),
        ),
        (
            CredentialStoreDisposition::SettledPostEffectFailure,
            CredentialStoreCauseInput::RefusalDetail(
                CredentialStoreRefusalDetail::ReplayedFailure {
                    outcome: build_observed_settlement_outcome(Default::default()),
                },
            ),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(disposition, cause)| {
            (
                disposition,
                CredentialStoreError::try_new(build_credential_store_error_constructor_params(
                    CredentialStoreErrorConstructorParamsOverrides {
                        disposition: Some(disposition),
                        cause: Some(cause),
                        unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                            Default::default(),
                        )),
                        ..Default::default()
                    },
                )),
            )
        })
        .collect();

    // Assert
    for (disposition, result) in results {
        assert_eq!(
            result,
            Err(
                CredentialStoreErrorValidationError::UnconsumedInputsOnPostCustodyDisposition {
                    disposition,
                }
            )
        );
    }
} // try_new_refuses_unconsumed_inputs_on_post_custody_dispositions

/// Covers: IW-04, CR-07, BRANCH-ERROR-TRY-NEW-REPLAYED-WITH-UNCONSUMED-REFUSED
/// Contract: try_new refuses non-empty unconsumed_inputs on ReplayedFailure paired with a pre-effect disposition, dropping wrappers and returning UnconsumedInputsOnReplayedFailure.
/// Arrange: CredentialStoreErrorConstructorParams for ValueRefusal and PreEffectFailure carrying ReplayedFailure and non-empty unconsumed_inputs.
/// Act: invoke CredentialStoreError::try_new on both cases.
/// Assert: both return Err(CredentialStoreErrorValidationError::UnconsumedInputsOnReplayedFailure).
#[test]
fn try_new_refuses_unconsumed_inputs_on_replayed_failure() {
    // Arrange
    let pre_dispositions = [
        CredentialStoreDisposition::ValueRefusal,
        CredentialStoreDisposition::PreEffectFailure,
    ];

    // Act
    let results = pre_dispositions.map(|disposition| {
        CredentialStoreError::try_new(build_credential_store_error_constructor_params(
            CredentialStoreErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                cause: Some(CredentialStoreCauseInput::RefusalDetail(
                    CredentialStoreRefusalDetail::ReplayedFailure {
                        outcome: build_observed_settlement_outcome(Default::default()),
                    },
                )),
                unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                    Default::default(),
                )),
                ..Default::default()
            },
        ))
    });

    // Assert
    assert_eq!(
        results,
        [
            Err(CredentialStoreErrorValidationError::UnconsumedInputsOnReplayedFailure),
            Err(CredentialStoreErrorValidationError::UnconsumedInputsOnReplayedFailure),
        ]
    );
} // try_new_refuses_unconsumed_inputs_on_replayed_failure

/// Covers: IW-04, XA-04, BRANCH-ERROR-TRY-NEW-REPLAYED-AMBIGUOUS-DISPOSITION-REFUSED
/// Contract: try_new refuses AmbiguousInFlightFailure paired with ReplayedFailure and empty unconsumed_inputs, returning AmbiguousDispositionOnReplayedFailure.
/// Arrange: CredentialStoreErrorConstructorParams with AmbiguousInFlightFailure, ReplayedFailure, and empty unconsumed_inputs.
/// Act: invoke CredentialStoreError::try_new.
/// Assert: returns Err(CredentialStoreErrorValidationError::AmbiguousDispositionOnReplayedFailure).
#[test]
fn try_new_refuses_ambiguous_disposition_on_replayed_failure() {
    // Arrange
    let params = build_credential_store_error_constructor_params(
        CredentialStoreErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::AmbiguousInFlightFailure),
            cause: Some(CredentialStoreCauseInput::RefusalDetail(
                CredentialStoreRefusalDetail::ReplayedFailure {
                    outcome: build_observed_settlement_outcome(Default::default()),
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let result = CredentialStoreError::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(CredentialStoreErrorValidationError::AmbiguousDispositionOnReplayedFailure)
    );
} // try_new_refuses_ambiguous_disposition_on_replayed_failure

/// Covers: IW-04, XA-04, BRANCH-ERROR-TRY-NEW-PRE-EFFECT-REFUSAL-POST-CUSTODY-DISPOSITION-REFUSED
/// Contract: try_new refuses SettledPostEffectFailure or AmbiguousInFlightFailure paired with any pre-effect refusal detail and empty unconsumed_inputs.
/// Arrange: SettledPostEffectFailure with ReceiptFormRefusal and AmbiguousInFlightFailure with KeyPayloadMismatch, both with empty unconsumed_inputs.
/// Act: invoke CredentialStoreError::try_new on both cases.
/// Assert: returns Err(PostCustodyDispositionOnPreEffectRefusal { disposition }) for each post-custody disposition.
#[test]
fn try_new_refuses_post_custody_disposition_on_pre_effect_refusal() {
    // Arrange
    let settled_params = build_credential_store_error_constructor_params(
        CredentialStoreErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::SettledPostEffectFailure),
            cause: Some(CredentialStoreCauseInput::RefusalDetail(
                CredentialStoreRefusalDetail::ReceiptFormRefusal {
                    mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                        received_form: PrincipalIdFormDescriptor::EvmBytes20,
                    },
                },
            )),
            ..Default::default()
        },
    );
    let ambiguous_params = build_credential_store_error_constructor_params(
        CredentialStoreErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::AmbiguousInFlightFailure),
            cause: Some(CredentialStoreCauseInput::RefusalDetail(
                CredentialStoreRefusalDetail::KeyPayloadMismatch,
            )),
            ..Default::default()
        },
    );

    // Act
    let settled_result = CredentialStoreError::try_new(settled_params);
    let ambiguous_result = CredentialStoreError::try_new(ambiguous_params);

    // Assert
    assert_eq!(
        settled_result,
        Err(
            CredentialStoreErrorValidationError::PostCustodyDispositionOnPreEffectRefusal {
                disposition: CredentialStoreDisposition::SettledPostEffectFailure,
            }
        )
    );
    assert_eq!(
        ambiguous_result,
        Err(
            CredentialStoreErrorValidationError::PostCustodyDispositionOnPreEffectRefusal {
                disposition: CredentialStoreDisposition::AmbiguousInFlightFailure,
            }
        )
    );
} // try_new_refuses_post_custody_disposition_on_pre_effect_refusal

/// Covers: IW-04, CR-07, XA-04, BRANCH-ERROR-TRY-NEW-VALID
/// Contract: try_new admits all valid pre-effect member, post-custody member, pre-effect refusal, and settled replayed-failure combinations, matching the corresponding infallible constructors.
/// Arrange: four valid CredentialStoreErrorConstructorParams covering all four arms alongside their expected infallible CredentialStoreError instances.
/// Act: invoke CredentialStoreError::try_new on all four cases.
/// Assert: each call returns Ok(error) equal to its matching infallible constructor output and preserves downcastable opaque member sources on member-source arms.
#[test]
fn try_new_admits_all_valid_arm_combinations() {
    // Arrange
    let outcome = build_observed_settlement_outcome(Default::default());
    let expected_pre_source = build_synthetic_credential_store_member_error(
        SyntheticCredentialStoreMemberErrorOverrides {
            label: Some("try_new_pre_member_source"),
        },
    );
    let expected_post_source = build_synthetic_credential_store_member_error(
        SyntheticCredentialStoreMemberErrorOverrides {
            label: Some("try_new_post_member_source"),
        },
    );
    let expected_pre_member = build_pre_effect_member_credential_store_error(
        PreEffectMemberErrorParamsOverrides::default(),
    );
    let expected_post_member =
        build_post_custody_member_credential_store_error(PostCustodyMemberErrorParamsOverrides {
            disposition: Some(PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure),
            member_identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
            ..Default::default()
        });
    let expected_pre_refusal =
        build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
            operation_kind: Some(CredentialStoreOperationKind::LoadWrappingKey),
            detail: Some(PreEffectCredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput),
            ..Default::default()
        });
    let expected_replayed =
        build_replayed_failure_credential_store_error(ReplayedFailureErrorParamsOverrides {
            operation_kind: Some(CredentialStoreOperationKind::RetireWrappingKey),
            outcome: Some(outcome.clone()),
            ..Default::default()
        });

    // Act
    let actual_pre_member =
        CredentialStoreError::try_new(build_credential_store_error_constructor_params(
            CredentialStoreErrorConstructorParamsOverrides {
                cause: Some(CredentialStoreCauseInput::MemberSource {
                    member_identifier: CredentialStoreIdentifier::MacosKeychain,
                    source: Box::new(expected_pre_source.clone()),
                }),
                unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                    Default::default(),
                )),
                ..Default::default()
            },
        ));
    let actual_post_member =
        CredentialStoreError::try_new(build_credential_store_error_constructor_params(
            CredentialStoreErrorConstructorParamsOverrides {
                disposition: Some(CredentialStoreDisposition::AmbiguousInFlightFailure),
                operation_kind: Some(CredentialStoreOperationKind::RotateWrappingKey),
                cause: Some(CredentialStoreCauseInput::MemberSource {
                    member_identifier: CredentialStoreIdentifier::WindowsDpapi,
                    source: Box::new(expected_post_source.clone()),
                }),
                ..Default::default()
            },
        ));
    let actual_pre_refusal =
        CredentialStoreError::try_new(build_credential_store_error_constructor_params(
            CredentialStoreErrorConstructorParamsOverrides {
                disposition: Some(CredentialStoreDisposition::ValueRefusal),
                operation_kind: Some(CredentialStoreOperationKind::LoadWrappingKey),
                cause: Some(CredentialStoreCauseInput::RefusalDetail(
                    CredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput,
                )),
                unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                    Default::default(),
                )),
            },
        ));
    let actual_replayed =
        CredentialStoreError::try_new(build_credential_store_error_constructor_params(
            CredentialStoreErrorConstructorParamsOverrides {
                disposition: Some(CredentialStoreDisposition::SettledPostEffectFailure),
                operation_kind: Some(CredentialStoreOperationKind::RetireWrappingKey),
                cause: Some(CredentialStoreCauseInput::RefusalDetail(
                    CredentialStoreRefusalDetail::ReplayedFailure { outcome },
                )),
                ..Default::default()
            },
        ));

    // Assert
    assert_eq!(actual_pre_member.as_ref(), Ok(&expected_pre_member));
    assert_eq!(
        actual_pre_member.as_ref().ok().and_then(
            CredentialStoreError::member_source_as::<SyntheticCredentialStoreMemberError>
        ),
        Some(&expected_pre_source)
    );
    assert_eq!(actual_post_member.as_ref(), Ok(&expected_post_member));
    assert_eq!(
        actual_post_member.as_ref().ok().and_then(
            CredentialStoreError::member_source_as::<SyntheticCredentialStoreMemberError>
        ),
        Some(&expected_post_source)
    );
    assert_eq!(actual_pre_refusal, Ok(expected_pre_refusal));
    assert_eq!(actual_replayed, Ok(expected_replayed));
} // try_new_admits_all_valid_arm_combinations

/// Covers: XA-04, BRANCH-VALIDATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: every CredentialStoreErrorValidationError variant renders a secret-free Display message including carried disposition names and returns None from Error::source.
/// Arrange: all four CredentialStoreErrorValidationError variants.
/// Act: format each variant via Display and query Error::source.
/// Assert: every variant returns None from source() and renders a descriptive secret-free message containing the carried disposition name where applicable.
#[test]
fn validation_error_display_is_secret_free_and_source_is_none() {
    // Arrange
    let variants = [
        CredentialStoreErrorValidationError::UnconsumedInputsOnPostCustodyDisposition {
            disposition: CredentialStoreDisposition::SettledPostEffectFailure,
        },
        CredentialStoreErrorValidationError::UnconsumedInputsOnReplayedFailure,
        CredentialStoreErrorValidationError::AmbiguousDispositionOnReplayedFailure,
        CredentialStoreErrorValidationError::PostCustodyDispositionOnPreEffectRefusal {
            disposition: CredentialStoreDisposition::AmbiguousInFlightFailure,
        },
    ];

    // Act
    let rendered = variants.map(|v| (format!("{v}"), v.source().is_none()));

    // Assert
    assert!(rendered[0].0.contains("settled_post_effect_failure"));
    assert!(rendered[1].0.contains("replayed_failure"));
    assert!(rendered[2].0.contains("ambiguous_in_flight_failure"));
    assert!(rendered[3].0.contains("ambiguous_in_flight_failure"));
    for (_, is_none) in rendered {
        assert!(is_none);
    }
} // validation_error_display_is_secret_free_and_source_is_none
