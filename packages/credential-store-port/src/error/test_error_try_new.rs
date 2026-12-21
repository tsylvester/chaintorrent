//! Unit tests proving fallible [`CredentialStoreError::try_new`] boundary validation and [`CredentialStoreErrorValidationError`] formatting and source behavior of [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{CredentialStoreIdentifier, CredentialStoreOperationKind};

use super::{
    CredentialStoreCauseInput, CredentialStoreDisposition, CredentialStoreError,
    CredentialStoreErrorConstructorParamsOverrides, CredentialStoreErrorValidationError,
    CredentialStoreReceiptFormMismatch, CredentialStoreRefusalDetail,
    PostCustodyCredentialStoreDisposition, PostCustodyMemberErrorParamsOverrides,
    PreEffectCredentialStoreRefusalDetail, PreEffectMemberErrorParamsOverrides,
    PreEffectRefusalErrorParamsOverrides, ReplayedFailureErrorParamsOverrides,
    SyntheticCredentialStoreMemberError, SyntheticCredentialStoreMemberErrorOverrides,
    build_credential_store_error_constructor_params, build_credential_store_unconsumed_inputs,
    build_post_custody_member_credential_store_error,
    build_pre_effect_member_credential_store_error,
    build_pre_effect_refusal_credential_store_error, build_replayed_failure_credential_store_error,
    build_synthetic_credential_store_member_error,
};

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

/// Covers: IW-04, XA-04@v2, BRANCH-ERROR-TRY-NEW-REPLAYED-AMBIGUOUS-DISPOSITION-REFUSED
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

/// Covers: IW-04, XA-04@v2, BRANCH-ERROR-TRY-NEW-PRE-EFFECT-REFUSAL-POST-CUSTODY-DISPOSITION-REFUSED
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

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-TRY-NEW-VALID@v2
/// Contract: try_new admits all valid pre-effect member, post-custody member, pre-effect refusal, and settled replayed-failure combinations, returning pointer-sized (< 128 bytes) boxed CredentialStoreError matching the corresponding infallible constructors.
/// Arrange: four valid CredentialStoreErrorConstructorParams covering all four arms alongside their expected infallible CredentialStoreError instances.
/// Act: invoke CredentialStoreError::try_new on all four cases and inspect size_of::<CredentialStoreError>().
/// Assert: size_of::<CredentialStoreError>() equals size_of::<usize>() and is < 128, each call returns Ok(error) equal to its matching infallible constructor output, and member-source arms preserve downcastable opaque sources.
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

    let error_size = std::mem::size_of::<CredentialStoreError>();

    // Assert
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size < 128);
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

/// Covers: XA-04@v2, BRANCH-VALIDATION-ERROR-DISPLAY-AND-SOURCE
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
