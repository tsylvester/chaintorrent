//! Unit tests proving secret-free [`CredentialStoreError`] / [`CredentialStoreCauseInput`] diagnostics and `test-support` outer equality of [`super`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WrappingKeyWidthClass,
};

use super::{
    CredentialStoreCauseInput, CredentialStoreErrorConstructorParamsOverrides,
    CredentialStoreRefusalDetail, CredentialStoreUnconsumedInputs,
    CredentialStoreUnconsumedInputsOverrides, PostCustodyCredentialStoreDisposition,
    PostCustodyMemberErrorParamsOverrides, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectMemberErrorParamsOverrides,
    PreEffectRefusalErrorParamsOverrides, ReplayedFailureErrorParamsOverrides,
    SettledCredentialStoreDisposition, SyntheticCredentialStoreMemberErrorOverrides,
    build_credential_store_error, build_credential_store_unconsumed_inputs,
    build_post_custody_member_credential_store_error,
    build_pre_effect_member_credential_store_error,
    build_pre_effect_refusal_credential_store_error, build_replayed_failure_credential_store_error,
    build_synthetic_credential_store_member_error,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct DistinctMemberSourceError {
    code: u16,
}

impl std::fmt::Display for DistinctMemberSourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "distinct_member_source_error({})", self.code)
    }
}

impl Error for DistinctMemberSourceError {}

/// Covers: CR-07, XA-04@v2, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display on CredentialStoreError and Debug on CredentialStoreCauseInput render "credential_store_port", operation, disposition, member/refusal detail, recovery_action, and form-descriptor summaries with zero raw secret bytes.
/// Arrange: all four CredentialStoreError arms (with unique ASCII sentinel bytes inside pre-effect unconsumed wrappers) plus both CredentialStoreCauseInput variants.
/// Act: format all errors via Debug and Display and both cause inputs via Debug.
/// Assert: outputs include all required diagnostic identifiers/descriptors and never expose sentinel secret bytes.
#[test]
fn error_and_cause_debug_and_display_are_actionable_and_secret_free() {
    // Arrange
    let sentinel_a = b"SECRET_ERR_SENTINEL_SINGLE_USE_1";
    let sentinel_b = b"SECRET_ERR_SENTINEL_MATERIAL___2";
    let pre_member =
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
                                    secret_bytes: Some(sentinel_a.to_vec()),
                                },
                            ))),
                        },
                    ))),
                    secret_material: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                            ),
                            secret_bytes: Some(sentinel_b.to_vec()),
                        },
                    ))),
                },
            )),
            ..Default::default()
        });
    let post_member =
        build_post_custody_member_credential_store_error(PostCustodyMemberErrorParamsOverrides {
            disposition: Some(PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure),
            ..Default::default()
        });
    let pre_refusal =
        build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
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
                                    secret_bytes: Some(sentinel_a.to_vec()),
                                },
                            ))),
                        },
                    ))),
                    secret_material: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                            ),
                            secret_bytes: Some(sentinel_b.to_vec()),
                        },
                    ))),
                },
            )),
            ..Default::default()
        });
    let replayed = build_replayed_failure_credential_store_error(
        ReplayedFailureErrorParamsOverrides::default(),
    );
    let cause_member = CredentialStoreCauseInput::MemberSource {
        member_identifier: CredentialStoreIdentifier::LinuxSecretService,
        source: Box::new(build_synthetic_credential_store_member_error(
            Default::default(),
        )),
    };
    let cause_refusal =
        CredentialStoreCauseInput::RefusalDetail(CredentialStoreRefusalDetail::KeyPayloadMismatch);

    // Act
    let pre_member_disp = format!("{pre_member}");
    let pre_member_dbg = format!("{pre_member:?}");
    let post_member_disp = format!("{post_member}");
    let post_member_dbg = format!("{post_member:?}");
    let pre_refusal_disp = format!("{pre_refusal}");
    let pre_refusal_dbg = format!("{pre_refusal:?}");
    let replayed_disp = format!("{replayed}");
    let replayed_dbg = format!("{replayed:?}");
    let cause_member_dbg = format!("{cause_member:?}");
    let cause_refusal_dbg = format!("{cause_refusal:?}");

    // Assert
    assert!(pre_member_disp.contains("credential_store_port"));
    assert!(pre_member_disp.contains("store_wrapping_key"));
    assert!(pre_member_disp.contains("pre_effect_failure"));
    assert!(pre_member_disp.contains("macos_keychain"));
    assert!(pre_member_disp.contains("synthetic_credential_store_member_error"));
    assert!(pre_member_disp.contains("verify_keystore_availability"));
    assert!(pre_member_disp.contains("wrapping_key:custody_protected:32B"));
    assert!(pre_member_dbg.contains("credential_store_port"));
    assert!(pre_member_dbg.contains("verify_keystore_availability"));
    assert!(post_member_disp.contains("credential_store_port"));
    assert!(post_member_disp.contains("ambiguous_in_flight_failure"));
    assert!(post_member_disp.contains("reconcile_lapsed_lease"));
    assert!(post_member_dbg.contains("ambiguous_in_flight_failure"));
    assert!(pre_refusal_disp.contains("credential_store_port"));
    assert!(pre_refusal_disp.contains("receipt_form_refusal"));
    assert!(pre_refusal_disp.contains("inspect_inputs_without_side_effect"));
    assert!(pre_refusal_dbg.contains("inspect_inputs_without_side_effect"));
    assert!(replayed_disp.contains("credential_store_port"));
    assert!(replayed_disp.contains("replayed_failure"));
    assert!(replayed_disp.contains("inspect_settlement_or_compensate_saga"));
    assert!(replayed_dbg.contains("inspect_settlement_or_compensate_saga"));
    assert!(cause_member_dbg.contains("linux_secret_service"));
    assert!(cause_refusal_dbg.contains("KeyPayloadMismatch"));
    for text in [
        &pre_member_disp,
        &pre_member_dbg,
        &post_member_disp,
        &post_member_dbg,
        &pre_refusal_disp,
        &pre_refusal_dbg,
        &replayed_disp,
        &replayed_dbg,
        &cause_member_dbg,
        &cause_refusal_dbg,
    ] {
        assert!(!text.contains("SECRET_ERR_SENTINEL_SINGLE_USE_1"));
        assert!(!text.contains("SECRET_ERR_SENTINEL_MATERIAL___2"));
    }
} // error_and_cause_debug_and_display_are_actionable_and_secret_free

/// Covers: IW-04, CR-07, BRANCH-ERROR-TEST-OUTER-EQ-MATCH
/// Contract: under test-support, PartialEq and Eq match equal outer metadata, cause (ignoring opaque source type/message on MemberSource), and constant-time-equal unconsumed wrappers.
/// Arrange: pairs of pre-effect member errors with distinct opaque source concrete types, post-custody member errors with distinct source types, pre-effect refusal errors, and replayed failure errors.
/// Act: compare each matching pair using == and verify build_credential_store_error defaults match.
/// Assert: every matching pair compares equal.
#[test]
fn error_outer_equality_matches_across_opaque_sources_and_all_arms() {
    // Arrange
    let pre_member_a =
        build_pre_effect_member_credential_store_error(PreEffectMemberErrorParamsOverrides {
            source: Some(Box::new(build_synthetic_credential_store_member_error(
                SyntheticCredentialStoreMemberErrorOverrides {
                    label: Some("source_alpha"),
                },
            ))),
            ..Default::default()
        });
    let pre_member_b =
        build_pre_effect_member_credential_store_error(PreEffectMemberErrorParamsOverrides {
            source: Some(Box::new(DistinctMemberSourceError { code: 409 })),
            ..Default::default()
        });
    let post_member_a = build_post_custody_member_credential_store_error(
        PostCustodyMemberErrorParamsOverrides::default(),
    );
    let post_member_b =
        build_post_custody_member_credential_store_error(PostCustodyMemberErrorParamsOverrides {
            source: Some(Box::new(DistinctMemberSourceError { code: 500 })),
            ..Default::default()
        });
    let pre_refusal_a =
        build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
            detail: Some(PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict),
            ..Default::default()
        });
    let pre_refusal_b =
        build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
            detail: Some(PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict),
            ..Default::default()
        });
    let replayed_a =
        build_replayed_failure_credential_store_error(ReplayedFailureErrorParamsOverrides {
            disposition: Some(SettledCredentialStoreDisposition::ValueRefusal),
            ..Default::default()
        });
    let replayed_b =
        build_replayed_failure_credential_store_error(ReplayedFailureErrorParamsOverrides {
            disposition: Some(SettledCredentialStoreDisposition::ValueRefusal),
            ..Default::default()
        });
    let built_a =
        build_credential_store_error(CredentialStoreErrorConstructorParamsOverrides::default());
    let built_b =
        build_credential_store_error(CredentialStoreErrorConstructorParamsOverrides::default());

    // Act
    let results = [
        pre_member_a == pre_member_b,
        post_member_a == post_member_b,
        pre_refusal_a == pre_refusal_b,
        replayed_a == replayed_b,
        built_a == built_b,
    ];

    // Assert
    assert_eq!(results, [true, true, true, true, true]);
} // error_outer_equality_matches_across_opaque_sources_and_all_arms

/// Covers: IW-04, CR-07, BRANCH-ERROR-TEST-OUTER-EQ-MISMATCH
/// Contract: under test-support, PartialEq returns false when disposition, operation_kind, cause arm, member_identifier, refusal detail, or unconsumed wrapper content differs.
/// Arrange: baseline pre-effect member error alongside errors differing in disposition, operation_kind, member_identifier, cause arm, unconsumed wrapper presence, and unconsumed wrapper bytes, plus two refusal errors with distinct refusal details.
/// Act: compare baseline against each divergent error and compare the two distinct refusal errors.
/// Assert: every comparison returns false.
#[test]
fn error_outer_equality_rejects_any_outer_or_wrapper_difference() {
    // Arrange
    let baseline = build_pre_effect_member_credential_store_error(
        PreEffectMemberErrorParamsOverrides::default(),
    );
    let diff_disposition =
        build_pre_effect_member_credential_store_error(PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
            ..Default::default()
        });
    let diff_operation =
        build_pre_effect_member_credential_store_error(PreEffectMemberErrorParamsOverrides {
            operation_kind: Some(CredentialStoreOperationKind::RotateWrappingKey),
            ..Default::default()
        });
    let diff_member =
        build_pre_effect_member_credential_store_error(PreEffectMemberErrorParamsOverrides {
            member_identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
            ..Default::default()
        });
    let diff_cause_arm =
        build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(PreEffectCredentialStoreDisposition::PreEffectFailure),
            ..Default::default()
        });
    let diff_wrapper_presence =
        build_pre_effect_member_credential_store_error(PreEffectMemberErrorParamsOverrides {
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
            ..Default::default()
        });
    let diff_wrapper_bytes =
        build_pre_effect_member_credential_store_error(PreEffectMemberErrorParamsOverrides {
            unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides {
                    secret_material: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                            ),
                            secret_bytes: Some(vec![0xFE_u8; 32]),
                        },
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let refusal_live =
        build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
            detail: Some(PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict),
            ..Default::default()
        });
    let refusal_mismatch =
        build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
            detail: Some(PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch),
            ..Default::default()
        });

    // Act
    let results = [
        baseline == diff_disposition,
        baseline == diff_operation,
        baseline == diff_member,
        baseline == diff_cause_arm,
        baseline == diff_wrapper_presence,
        baseline == diff_wrapper_bytes,
        refusal_live == refusal_mismatch,
    ];

    // Assert
    assert_eq!(results, [false; 7]);
} // error_outer_equality_rejects_any_outer_or_wrapper_difference
