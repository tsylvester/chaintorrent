//! Unit tests for move-only `KdfUnconsumedInputs` recovery, `split_unconsumed_inputs`, lifting
//! into `kdf_port::error::KdfError` with opaque-source downcasting, and secret-free
//! `Debug`/`Display` and `Error::source` chaining.

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseScope, SingleUseWrapperConstructorParamsOverrides,
    SingleUseWrapperError, build_single_use_wrapper,
};
use kdf_port::declaration::{
    KdfDeclarationError, KdfDomainProfile, KdfIdentifier, KdfOperationMode,
};
use kdf_port::error::{
    KdfCauseKind, KdfPreEffectDisposition, KdfPreEffectMemberErrorParamsOverrides,
    KdfUnconsumedInputs, KdfUnconsumedInputsOverrides, KdfUnconsumedKeyInput,
    build_kdf_pre_effect_member_error_params, build_kdf_unconsumed_inputs,
};

use super::{
    Blake3KeyedFramingReason, Blake3KeyedFramingStage, Blake3KeyedKdfError,
    Blake3KeyedKdfErrorParamsOverrides, Blake3KeyedKdfErrorParts,
    Blake3KeyedKdfErrorPartsOverrides, Blake3KeyedKdfErrorSplit, Blake3KeyedKdfFailureDetail,
    IntoKdfErrorParamsOverrides, build_blake3_keyed_kdf_error, build_blake3_keyed_kdf_error_params,
    build_blake3_keyed_kdf_error_parts, build_into_kdf_error_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-05@v2, BRANCH-RECOVER-UNCONSUMED-INPUTS-BY-MOVE
/// Contract: into_unconsumed_inputs and into_parts recover empty or populated move-only KdfUnconsumedInputs by value with zero copies while preserving exact metadata on Blake3KeyedKdfErrorParts.
/// Arrange: Blake3KeyedKdfError values holding empty inputs and the default populated 32-byte primary key wrapper.
/// Act: consume via into_unconsumed_inputs and into_parts.
/// Assert: recovered KdfUnconsumedInputs match expected empty and populated wrappers byte-for-byte under test equality, and Blake3KeyedKdfErrorParts equals the expected decomposed fields.
#[test]
fn into_unconsumed_inputs_and_into_parts_recover_single_use_inputs_by_move() {
    // Arrange
    assert_send_sync_static::<Blake3KeyedKdfErrorParts>();
    let detail = Blake3KeyedKdfFailureDetail::PrimaryKeyLengthInvalid {
        actual_bytes: 32,
        min_bytes: 16,
        max_bytes: 1_024,
    };
    let error_for_inputs = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        domain_profile: Some(Some(KdfDomainProfile::AssetSeed)),
        detail: Some(detail),
        ..Default::default()
    });
    let error_for_parts = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        domain_profile: Some(Some(KdfDomainProfile::AssetSeed)),
        detail: Some(detail),
        ..Default::default()
    });
    let empty_error = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        domain_profile: Some(None),
        detail: Some(Blake3KeyedKdfFailureDetail::SecondaryKeyForbidden),
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
    });

    // Act
    let recovered = error_for_inputs.into_unconsumed_inputs();
    let parts = error_for_parts.into_parts();
    let empty_recovered = empty_error.into_unconsumed_inputs();

    // Assert
    assert_eq!(
        recovered,
        build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default())
    );
    assert_eq!(empty_recovered, KdfUnconsumedInputs::empty());
    assert_eq!(
        parts,
        build_blake3_keyed_kdf_error_parts(Blake3KeyedKdfErrorPartsOverrides {
            domain_profile: Some(Some(KdfDomainProfile::AssetSeed)),
            detail: Some(detail),
            ..Default::default()
        })
    );
} // into_unconsumed_inputs_and_into_parts_recover_single_use_inputs_by_move

/// Covers: CR-05@v2, BRANCH-SPLIT-FOR-OPAQUE-MEMBER-SOURCE
/// Contract: split_unconsumed_inputs extracts move-only unconsumed_inputs while retaining identical member, domain_profile, and detail on member_error with empty unconsumed_inputs suitable for OpaqueKdfMemberError boxing.
/// Arrange: Blake3KeyedKdfError instances with empty and populated unconsumed inputs.
/// Act: invoke split_unconsumed_inputs on both and manually lift the populated split via KdfError::pre_effect_member_source.
/// Assert: member_error has empty unconsumed_inputs and identical metadata/detail, split.unconsumed_inputs equals the original wrappers, and manual lifting preserves opaque downcast and input recovery.
#[test]
fn split_unconsumed_inputs_separates_empty_member_error_for_opaque_boxing() {
    // Arrange
    assert_send_sync_static::<Blake3KeyedKdfErrorSplit>();
    let detail = Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
        stage: Blake3KeyedFramingStage::OutputDescriptor,
        reason: Blake3KeyedFramingReason::MalformedContextEncoding,
        actual_bytes: 96,
        max_bytes: 64,
    };
    let populated_error = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        domain_profile: Some(Some(KdfDomainProfile::SidecarWrappingMask)),
        detail: Some(detail),
        ..Default::default()
    });
    let empty_error = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        domain_profile: Some(None),
        detail: Some(detail),
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
    });

    // Act
    let split_populated = populated_error.split_unconsumed_inputs();
    let split_empty = empty_error.split_unconsumed_inputs();
    let expected_empty_member = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        domain_profile: Some(Some(KdfDomainProfile::SidecarWrappingMask)),
        detail: Some(detail),
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
    });
    let lifted = kdf_port::error::KdfError::pre_effect_member_source(
        build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
            disposition: Some(KdfPreEffectDisposition::PreEffectFailure),
            member: Some(split_populated.member_error.member()),
            domain_profile: Some(split_populated.member_error.domain_profile()),
            stage_key: Some(None),
            source: Some(Box::new(split_populated.member_error)),
            unconsumed_inputs: Some(split_populated.unconsumed_inputs),
        }),
    );

    // Assert
    assert!(split_empty.member_error.unconsumed_inputs().is_empty());
    assert!(split_empty.unconsumed_inputs.is_empty());
    assert_eq!(split_empty.member_error.domain_profile(), None);
    assert_eq!(
        lifted.downcast_member_source::<Blake3KeyedKdfError>(),
        Some(&expected_empty_member)
    );
    assert_eq!(
        lifted.into_unconsumed_inputs(),
        build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default())
    );
} // split_unconsumed_inputs_separates_empty_member_error_for_opaque_boxing

/// Covers: CR-05@v2, BRANCH-LIFT-INTO-KDF-ERROR-WITH-DOWNCAST-AND-RECOVERY
/// Contract: into_kdf_error lifts Blake3KeyedKdfError across every KdfPreEffectDisposition::ALL variant with member == Some(Blake3Keyed), stage_key == None, reference-downcastable empty-input Blake3KeyedKdfError source, and intact by-move KdfUnconsumedInputs recovery.
/// Arrange: combinations covering every KdfPreEffectDisposition::ALL variant, Some/None domain_profile, confinement and custody details, and empty/populated unconsumed inputs.
/// Act: lift each Blake3KeyedKdfError via into_kdf_error, inspect KdfError accessors and downcast_member_source, and recover unconsumed_inputs via KdfError::into_unconsumed_inputs.
/// Assert: member, disposition, domain_profile, stage_key == None, cause_kind == OpaqueMemberSource, downcast_member_source::<Blake3KeyedKdfError>() equals expected empty-input error, wrong-type downcast returns None, and recovered inputs match originals.
#[test]
fn into_kdf_error_lifts_across_pre_effect_dispositions_with_downcast_and_recovery() {
    // Arrange
    let cases = [
        (
            KdfPreEffectDisposition::ValueRefusal,
            Some(KdfDomainProfile::PublisherPieceGroupKey),
            Blake3KeyedKdfFailureDetail::OperationModeRefused {
                operation_mode: KdfOperationMode::DualPrfCombine,
            },
            true,
        ),
        (
            KdfPreEffectDisposition::PreEffectFailure,
            None,
            Blake3KeyedKdfFailureDetail::SecretBoundaryCustody {
                source: SecretWrapperError::EmptyDigestCustomization,
            },
            false,
        ),
    ];

    // Act
    let lifted_cases: Vec<_> = cases
        .into_iter()
        .map(|(disposition, domain_profile, detail, populate)| {
            let inputs = if populate {
                build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default())
            } else {
                KdfUnconsumedInputs::empty()
            };
            let member_error = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
                domain_profile: Some(domain_profile),
                detail: Some(detail),
                unconsumed_inputs: Some(inputs),
            });
            let kdf_error = member_error.into_kdf_error(build_into_kdf_error_params(
                IntoKdfErrorParamsOverrides {
                    disposition: Some(disposition),
                },
            ));
            (disposition, domain_profile, detail, populate, kdf_error)
        })
        .collect();

    // Assert
    assert_eq!(lifted_cases.len(), KdfPreEffectDisposition::ALL.len());
    for (disposition, domain_profile, detail, populate, kdf_error) in lifted_cases {
        let expected_downcast = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
            domain_profile: Some(domain_profile),
            detail: Some(detail),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
        });
        let expected_kdf_error = kdf_port::error::KdfError::pre_effect_member_source(
            build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
                disposition: Some(disposition),
                member: Some(KdfIdentifier::Blake3Keyed),
                domain_profile: Some(domain_profile),
                stage_key: Some(None),
                source: Some(Box::new(build_blake3_keyed_kdf_error(
                    Blake3KeyedKdfErrorParamsOverrides {
                        domain_profile: Some(domain_profile),
                        detail: Some(detail),
                        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
                    },
                ))),
                unconsumed_inputs: Some(if populate {
                    build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default())
                } else {
                    KdfUnconsumedInputs::empty()
                }),
            }),
        );
        assert_eq!(kdf_error, expected_kdf_error);
        assert_eq!(kdf_error.member(), Some(KdfIdentifier::Blake3Keyed));
        assert_eq!(kdf_error.disposition(), disposition.to_disposition());
        assert_eq!(kdf_error.domain_profile(), domain_profile);
        assert_eq!(kdf_error.stage_key(), None);
        assert_eq!(kdf_error.cause_kind(), KdfCauseKind::OpaqueMemberSource);
        assert_eq!(
            kdf_error.downcast_member_source::<Blake3KeyedKdfError>(),
            Some(&expected_downcast)
        );
        assert_eq!(
            kdf_error.downcast_member_source::<KdfDeclarationError>(),
            None
        );
        let recovered = kdf_error.into_unconsumed_inputs();
        if populate {
            assert_eq!(
                recovered,
                build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default())
            );
        } else {
            assert!(recovered.is_empty());
        }
    }
} // into_kdf_error_lifts_across_pre_effect_dispositions_with_downcast_and_recovery

/// Covers: CR-05@v2, BRANCH-MEMBER-ERROR-DEBUG-DISPLAY-AND-SOURCE
/// Contract: Debug and Display on Blake3KeyedKdfError (and Debug on Params, Parts, and Split) emit form-descriptor-only secret-free diagnostics omitting sentinel secret bytes, and Error::source chains boundary-wrapper errors while returning None on non-custody details.
/// Arrange: Blake3KeyedKdfError, Params, Parts, and Split values carrying sentinel secret bytes "SENTINEL_SECRET_MATERIAL_32BYTE!" across Some/None domain_profile and non-custody, SecretBoundaryCustody, and SingleUseBoundaryCustody details.
/// Act: format Debug and Display strings and inspect Error::source() on each Blake3KeyedKdfError.
/// Assert: no formatted output contains "SENTINEL_SECRET", Display includes member name, profile name (or "none"), detail text, and form descriptor, and Error::source() returns None on non-custody and exact Some(source) on both custody variants.
#[test]
fn member_error_debug_display_and_source_remain_secret_free_and_chain_boundary_errors() {
    // Arrange
    let sentinel = b"SENTINEL_SECRET_MATERIAL_32BYTE!";
    let non_custody_params =
        build_blake3_keyed_kdf_error_params(Blake3KeyedKdfErrorParamsOverrides {
            domain_profile: Some(None),
            detail: Some(Blake3KeyedKdfFailureDetail::KeyMaterialScheduleFailed {
                expected_bytes: 32,
                actual_bytes: 16,
            }),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(sentinel.to_vec()),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    }),
                ))),
                ..Default::default()
            })),
        });
    let secret_err = SecretWrapperError::EmptyDigestKey;
    let secret_custody_error = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        domain_profile: Some(Some(KdfDomainProfile::PublisherRoot)),
        detail: Some(Blake3KeyedKdfFailureDetail::SecretBoundaryCustody { source: secret_err }),
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(sentinel.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        })),
    });
    let single_use_err = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::Unscoped,
    };
    let single_use_custody_error =
        build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
            domain_profile: Some(Some(KdfDomainProfile::AssetSeed)),
            detail: Some(Blake3KeyedKdfFailureDetail::SingleUseBoundaryCustody {
                source: single_use_err,
            }),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(sentinel.to_vec()),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    }),
                ))),
                ..Default::default()
            })),
        });

    // Act
    let params_debug = format!("{non_custody_params:?}");
    let non_custody_error = Blake3KeyedKdfError::new(non_custody_params);
    let non_custody_debug = format!("{non_custody_error:?}");
    let non_custody_display = format!("{non_custody_error}");
    let non_custody_source_is_none = non_custody_error.source().is_none();

    let secret_debug = format!("{secret_custody_error:?}");
    let secret_display = format!("{secret_custody_error}");
    let secret_chained = secret_custody_error
        .source()
        .and_then(|err| err.downcast_ref::<SecretWrapperError>())
        .copied();

    let single_use_debug = format!("{single_use_custody_error:?}");
    let single_use_display = format!("{single_use_custody_error}");
    let single_use_chained = single_use_custody_error
        .source()
        .and_then(|err| err.downcast_ref::<SingleUseWrapperError>())
        .copied();

    let parts_debug = format!("{:?}", non_custody_error.into_parts());
    let split_debug = format!("{:?}", secret_custody_error.split_unconsumed_inputs());

    // Assert
    for text in [
        &params_debug,
        &non_custody_debug,
        &non_custody_display,
        &secret_debug,
        &secret_display,
        &single_use_debug,
        &single_use_display,
        &parts_debug,
        &split_debug,
    ] {
        assert!(
            !text.contains("SENTINEL_SECRET"),
            "diagnostic output must never expose secret bytes: {text}"
        );
    }
    for (display, expected_profile, expected_kind) in [
        (
            &non_custody_display,
            "domain_profile=none",
            "key_material_schedule_failed",
        ),
        (&secret_display, "publisher_root", "secret_boundary_custody"),
        (
            &single_use_display,
            "asset_seed",
            "single_use_boundary_custody",
        ),
    ] {
        assert!(display.contains("blake3_keyed"));
        assert!(display.contains(expected_profile));
        assert!(display.contains(expected_kind));
        assert!(display.contains("asset_scope:identity_signing_key:custody_protected:32B"));
    }
    assert!(non_custody_source_is_none);
    assert_eq!(secret_chained, Some(secret_err));
    assert_eq!(single_use_chained, Some(single_use_err));
} // member_error_debug_display_and_source_remain_secret_free_and_chain_boundary_errors
