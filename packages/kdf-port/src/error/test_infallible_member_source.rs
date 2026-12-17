//! Unit tests for `KdfPostCustodyDisposition` and infallible `KdfError` opaque member-source constructors (`pre_effect_member_source` and `post_custody_member_source`).

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::KdfIdentifier;

use super::{
    KdfDisposition, KdfError, KdfErrorConstructorParamsOverrides, KdfPostCustodyDisposition,
    KdfPostCustodyMemberErrorParamsOverrides, KdfPreEffectDisposition,
    KdfPreEffectMemberErrorParamsOverrides, KdfUnconsumedInputs, KdfUnconsumedInputsOverrides,
    KdfUnconsumedKeyInput, SyntheticKdfMemberError, SyntheticKdfMemberErrorOverrides,
    build_kdf_error, build_kdf_post_custody_member_error_params,
    build_kdf_pre_effect_member_error_params, build_kdf_unconsumed_inputs,
    build_synthetic_kdf_member_error,
};

/// Covers: CR-05@v2, CR-07@v2, BRANCH-KDF-ERROR-INFALLIBLE-MEMBER-SOURCE
/// Contract: KdfError::pre_effect_member_source and KdfError::post_custody_member_source enforce required member attribution across KdfPreEffectDisposition::ALL and KdfPostCustodyDisposition::ALL (ordered strictly ascending under Ord with distinct name() spellings), preserve opaque member sources for reference downcasting, and carry single-use inputs solely on pre-effect errors.
/// Arrange: KdfPreEffectMemberErrorParams (PreEffectFailure, sentinel single-use secret bytes, SyntheticKdfMemberError 303) and KdfPostCustodyMemberErrorParams across KdfPostCustodyDisposition::ALL (SettledPostEffect and AmbiguousInFlight, SyntheticKdfMemberError 606 and 707).
/// Act: evaluate KdfPostCustodyDisposition::ALL ordering and projections, format parameter Debug strings, construct errors via pre_effect_member_source and post_custody_member_source, assert whole outer equality, downcast SyntheticKdfMemberError by reference, and extract unconsumed_inputs by move.
/// Assert: KdfPostCustodyDisposition::ALL is strictly ascending with distinct canonical spellings, pre-effect Debug omits sentinel secret bytes, all errors match whole expected outer KdfError values and downcast exact member errors, pre-effect recovers single-use inputs intact, and post-custody errors carry empty unconsumed_inputs.
#[test]
fn kdf_error_infallible_member_source_constructors_preserve_opaque_downcast_and_phase_custody() {
    // Arrange
    let pre_sentinel = b"PRE_MEMBER_PARAM_SECRET_32_BYTES";
    let expected_pre_inputs = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(pre_sentinel.to_vec()),
                        ..SecretWrapperConstructorParamsOverrides::default()
                    },
                ))),
                ..SingleUseWrapperConstructorParamsOverrides::default()
            }),
        ))),
        ..KdfUnconsumedInputsOverrides::default()
    });
    let expected_pre_member_err =
        build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
            member: Some(KdfIdentifier::Kmac256),
            detail_code: Some(303_u16),
        });
    let pre_params =
        build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
            disposition: Some(KdfPreEffectDisposition::PreEffectFailure),
            member: Some(KdfIdentifier::Kmac256),
            source: Some(Box::new(expected_pre_member_err.clone())),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(pre_sentinel.to_vec()),
                                ..SecretWrapperConstructorParamsOverrides::default()
                            },
                        ))),
                        ..SingleUseWrapperConstructorParamsOverrides::default()
                    }),
                ))),
                ..KdfUnconsumedInputsOverrides::default()
            })),
            ..KdfPreEffectMemberErrorParamsOverrides::default()
        });
    let expected_pre_outer = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::PreEffectFailure),
        member: Some(Some(KdfIdentifier::Kmac256)),
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(pre_sentinel.to_vec()),
                            ..SecretWrapperConstructorParamsOverrides::default()
                        },
                    ))),
                    ..SingleUseWrapperConstructorParamsOverrides::default()
                }),
            ))),
            ..KdfUnconsumedInputsOverrides::default()
        })),
        ..KdfErrorConstructorParamsOverrides::default()
    });

    let post_cases = [
        (
            KdfPostCustodyDisposition::SettledPostEffect,
            KdfDisposition::SettledPostEffectFailure,
            KdfIdentifier::Kmac256,
            606_u16,
        ),
        (
            KdfPostCustodyDisposition::AmbiguousInFlight,
            KdfDisposition::AmbiguousInFlightFailure,
            KdfIdentifier::Blake3Keyed,
            707_u16,
        ),
    ]
    .map(|(post_disp, full_disp, member, detail_code)| {
        let member_err = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
            member: Some(member),
            detail_code: Some(detail_code),
        });
        let params =
            build_kdf_post_custody_member_error_params(KdfPostCustodyMemberErrorParamsOverrides {
                disposition: Some(post_disp),
                member: Some(member),
                source: Some(Box::new(member_err.clone())),
                ..KdfPostCustodyMemberErrorParamsOverrides::default()
            });
        let expected_outer = build_kdf_error(KdfErrorConstructorParamsOverrides {
            disposition: Some(full_disp),
            member: Some(Some(member)),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
            ..KdfErrorConstructorParamsOverrides::default()
        });
        (params, expected_outer, member_err)
    });

    // Act
    let ordered_post_custody: Vec<KdfPostCustodyDisposition> = KdfPostCustodyDisposition::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let post_custody_table =
        KdfPostCustodyDisposition::ALL.map(|d| (d, d.name(), d.to_disposition()));
    let pre_debug = format!("{pre_params:?}");
    let pre_err = KdfError::pre_effect_member_source(pre_params);
    let post_outcomes = post_cases.map(|(params, expected_outer, member_err)| {
        let post_debug = format!("{params:?}");
        let err = KdfError::post_custody_member_source(params);
        (post_debug, err, expected_outer, member_err)
    });

    // Assert
    assert_eq!(
        ordered_post_custody.as_slice(),
        &KdfPostCustodyDisposition::ALL
    );
    assert!(KdfPostCustodyDisposition::ALL[0] < KdfPostCustodyDisposition::ALL[1]);
    assert_eq!(
        post_custody_table,
        [
            (
                KdfPostCustodyDisposition::SettledPostEffect,
                "settled_post_effect_failure",
                KdfDisposition::SettledPostEffectFailure,
            ),
            (
                KdfPostCustodyDisposition::AmbiguousInFlight,
                "ambiguous_in_flight_failure",
                KdfDisposition::AmbiguousInFlightFailure,
            ),
        ]
    );
    assert!(!pre_debug.contains("PRE_MEMBER_PARAM_SECRET"));
    assert_eq!(pre_err, expected_pre_outer);
    assert_eq!(
        pre_err.downcast_member_source::<SyntheticKdfMemberError>(),
        Some(&expected_pre_member_err)
    );
    assert_eq!(pre_err.into_unconsumed_inputs(), expected_pre_inputs);

    for (post_debug, err, expected_outer, expected_member) in post_outcomes {
        assert!(post_debug.contains("KdfPostCustodyMemberErrorParams"));
        assert_eq!(err, expected_outer);
        assert_eq!(
            err.downcast_member_source::<SyntheticKdfMemberError>(),
            Some(&expected_member)
        );
        assert!(!err.has_unconsumed_inputs());
        assert!(err.into_unconsumed_inputs().is_empty());
    }
} // kdf_error_infallible_member_source_constructors_preserve_opaque_downcast_and_phase_custody
