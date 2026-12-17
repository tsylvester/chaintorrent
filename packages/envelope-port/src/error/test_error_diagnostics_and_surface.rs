//! Unit tests for [`EnvelopeError`] and [`EnvelopeErrorParts`] outer equality, secret-free `Debug`/`Display`, `std::error::Error::source`, and [`EnvelopeErrorValidationFailure`] / [`EnvelopeErrorConstructionError`] surfaces.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::{
    FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES, MlKem1024PairwiseWrapCoinsViewOverrides,
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, WrapCoinsView,
    build_ml_kem_1024_pairwise_wrap_coins_view, build_wrap_coins_product,
};

use crate::declaration::{EnvelopeIdentifier, EnvelopeOperation};

use super::{
    EnvelopeDisposition, EnvelopeErrorCause, EnvelopeErrorConstructionErrorOverrides,
    EnvelopeErrorConstructorParamsOverrides, EnvelopeErrorDomain, EnvelopeErrorValidationFailure,
    EnvelopeRefusalDetail, EnvelopeUnconsumedSingleUseInputs, SampleEnvelopeMemberError,
    SampleEnvelopeMemberErrorOverrides, build_envelope_error,
    build_envelope_error_construction_error, build_populated_envelope_unconsumed_single_use_inputs,
    build_sample_envelope_member_error,
};

/// Covers: CR-04@v2, IW-05@v2, BRANCH-ERROR-OUTER-EQUALITY
/// Contract: outer PartialEq on EnvelopeError and EnvelopeErrorParts compares disposition, outer cause, and unconsumed_wrap_coins_form() without comparing opaque member sources or private secret bytes.
/// Arrange: EnvelopeError and EnvelopeErrorParts pairs sharing disposition, MemberSource arm presence, and WrapCoinsFormDescriptor while differing in inner member error and secret coin bytes, alongside pairs differing in disposition, cause, or wrap_coins_form.
/// Act: evaluate PartialEq across matching and differing EnvelopeError and EnvelopeErrorParts pairs.
/// Assert: pairs with matching disposition, outer cause, and wrap_coins_form compare equal even when inner member sources and secret bytes differ; pairs differing in disposition, outer cause, or wrap_coins_form compare unequal.
#[test]
fn envelope_error_and_parts_outer_equality_compares_disposition_cause_and_wrap_coins_form() {
    // Arrange
    let custom_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
        }),
        secret_bytes: Some(vec![0x99_u8; FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES]),
    });
    let custom_pairwise_inputs = build_populated_envelope_unconsumed_single_use_inputs(
        WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
            view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
                build_ml_kem_1024_pairwise_wrap_coins_view(
                    MlKem1024PairwiseWrapCoinsViewOverrides {
                        transcript_digest: Some([0xAB_u8; BYTES64_IDENTIFIER_BYTES]),
                        hedged_mlkem_coin_m: Some(custom_secret),
                    },
                ),
            )),
        },
    );
    let err_a = build_envelope_error(EnvelopeErrorConstructorParamsOverrides {
        disposition: Some(EnvelopeDisposition::ValueRefusal),
        cause: Some(EnvelopeErrorCause::from_member_error(
            build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
                member: Some(EnvelopeIdentifier::MlKem1024),
                operation: Some(EnvelopeOperation::Wrap),
            }),
        )),
        unconsumed_single_use_inputs: Some(build_populated_envelope_unconsumed_single_use_inputs(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                ..WrapCoinsProductConstructorParamsOverrides::default()
            },
        )),
    });
    let err_b = build_envelope_error(EnvelopeErrorConstructorParamsOverrides {
        disposition: Some(EnvelopeDisposition::ValueRefusal),
        cause: Some(EnvelopeErrorCause::from_member_error(
            build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
                member: Some(EnvelopeIdentifier::MlKem1024P384),
                operation: Some(EnvelopeOperation::Unwrap),
            }),
        )),
        unconsumed_single_use_inputs: Some(custom_pairwise_inputs),
    });
    let err_diff_disp = build_envelope_error(EnvelopeErrorConstructorParamsOverrides {
        disposition: Some(EnvelopeDisposition::PreEffectFailure),
        unconsumed_single_use_inputs: Some(build_populated_envelope_unconsumed_single_use_inputs(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                ..WrapCoinsProductConstructorParamsOverrides::default()
            },
        )),
        ..EnvelopeErrorConstructorParamsOverrides::default()
    });
    let err_diff_cause = build_envelope_error(EnvelopeErrorConstructorParamsOverrides {
        disposition: Some(EnvelopeDisposition::ValueRefusal),
        cause: Some(EnvelopeErrorCause::RefusalDetail(
            EnvelopeRefusalDetail::LiveLeaseConflict,
        )),
        unconsumed_single_use_inputs: Some(build_populated_envelope_unconsumed_single_use_inputs(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                ..WrapCoinsProductConstructorParamsOverrides::default()
            },
        )),
    });
    let err_diff_form = build_envelope_error(EnvelopeErrorConstructorParamsOverrides {
        disposition: Some(EnvelopeDisposition::ValueRefusal),
        ..EnvelopeErrorConstructorParamsOverrides::default()
    });

    // Act
    // Assert
    assert_eq!(err_a, err_b);
    assert_ne!(err_a, err_diff_disp);
    assert_ne!(err_a, err_diff_cause);
    assert_ne!(err_a, err_diff_form);

    let parts_a = err_a.into_parts();
    let parts_b = err_b.into_parts();
    let parts_diff_disp = err_diff_disp.into_parts();
    let parts_diff_cause = err_diff_cause.into_parts();
    let parts_diff_form = err_diff_form.into_parts();
    assert_eq!(parts_a, parts_b);
    assert_ne!(parts_a, parts_diff_disp);
    assert_ne!(parts_a, parts_diff_cause);
    assert_ne!(parts_a, parts_diff_form);
} // envelope_error_and_parts_outer_equality_compares_disposition_cause_and_wrap_coins_form

/// Covers: CR-04@v2, IW-05@v2, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-ERROR-STD-SOURCE-MEMBER, BRANCH-ERROR-STD-SOURCE-NONE-ON-FAMILY-REFUSAL
/// Contract: EnvelopeError formats form-descriptor-only Debug and Display with zero raw secret bytes, returns Some(member_source) from Error::source on MemberSource, and returns None from Error::source on RefusalDetail.
/// Arrange: one MemberSource EnvelopeError carrying ASCII secret marker "ENVELOPE_ERROR_WRAP_COIN_SECRET!" inside MlKem1024PairwiseSecretSync WrapCoinsProduct, and one RefusalDetail(LiveLeaseConflict) EnvelopeError with empty single-use inputs.
/// Act: format Debug and Display and evaluate std::error::Error::source() on both EnvelopeError instances.
/// Assert: Debug renders disposition and unconsumed_wrap_coins_form variants and Display renders canonical disposition and descriptor names while both omit the secret marker; Error::source downcasts to Some(&expected_member_err) on MemberSource and returns None on RefusalDetail.
#[test]
fn envelope_error_formats_secret_free_debug_and_display_and_exposes_std_error_source() {
    // Arrange
    let expected_member_err =
        build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
            member: Some(EnvelopeIdentifier::MlKem1024),
            operation: Some(EnvelopeOperation::Wrap),
        });
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
        }),
        secret_bytes: Some(b"ENVELOPE_ERROR_WRAP_COIN_SECRET!".to_vec()),
    });
    let coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
            build_ml_kem_1024_pairwise_wrap_coins_view(MlKem1024PairwiseWrapCoinsViewOverrides {
                transcript_digest: Some([0x77_u8; BYTES64_IDENTIFIER_BYTES]),
                hedged_mlkem_coin_m: Some(secret),
            }),
        )),
    });
    let member_err = build_envelope_error(EnvelopeErrorConstructorParamsOverrides {
        disposition: Some(EnvelopeDisposition::ValueRefusal),
        cause: Some(EnvelopeErrorCause::from_member_error(
            expected_member_err.clone(),
        )),
        unconsumed_single_use_inputs: Some(EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
            coins,
        )),
    });
    let refusal_err = build_envelope_error(EnvelopeErrorConstructorParamsOverrides {
        disposition: Some(EnvelopeDisposition::PreEffectFailure),
        cause: Some(EnvelopeErrorCause::RefusalDetail(
            EnvelopeRefusalDetail::LiveLeaseConflict,
        )),
        unconsumed_single_use_inputs: Some(EnvelopeUnconsumedSingleUseInputs::empty()),
    });

    // Act
    let member_debug = format!("{member_err:?}");
    let member_display = format!("{member_err}");
    let refusal_display = format!("{refusal_err}");
    let member_std_source = member_err
        .source()
        .and_then(|src| src.downcast_ref::<SampleEnvelopeMemberError>());
    let refusal_std_source = refusal_err.source();

    // Assert
    assert!(!member_debug.contains("ENVELOPE_ERROR_WRAP_COIN_SECRET!"));
    assert!(member_debug.contains("ValueRefusal"));
    assert!(member_debug.contains("unconsumed_wrap_coins_form"));
    assert!(member_debug.contains("MlKem1024PairwiseSecretSync"));
    assert!(!member_display.contains("ENVELOPE_ERROR_WRAP_COIN_SECRET!"));
    assert_eq!(
        member_display,
        "envelope error (value_refusal): member_source: sample envelope member `ml_kem_1024` failed during `wrap` [unconsumed_wrap_coins=wrap_coins_ml_kem_1024_pairwise_secret_sync]"
    );
    assert_eq!(
        refusal_display,
        "envelope error (pre_effect_failure): live_lease_conflict"
    );
    assert_eq!(member_std_source, Some(&expected_member_err));
    assert!(refusal_std_source.is_none());
} // envelope_error_formats_secret_free_debug_and_display_and_exposes_std_error_source

/// Covers: CR-04@v2, IW-05@v2, BRANCH-VALIDATION-AND-CONSTRUCTION-ERROR-SURFACE
/// Contract: EnvelopeErrorValidationFailure formats canonical spellings and returns None from Error::source, while EnvelopeErrorConstructionError exposes reason(), Error::source(), outer PartialEq, secret-free Debug/Display, and single-use move recovery.
/// Arrange: all four EnvelopeErrorValidationFailure variants plus populated and empty EnvelopeErrorConstructionError instances carrying ASCII secret marker "CONSTRUCTION_ERR_COIN_SECRET_32!".
/// Act: format Display and query Error::source on every validation failure, and inspect reason(), has_unconsumed_single_use_inputs(), unconsumed_wrap_coins_form(), Error::source(), outer equality across reason and form variations, Debug/Display, into_unconsumed_single_use_inputs(), and into_unconsumed_wrap_coins() on construction errors.
/// Assert: all four validation failures render canonical names with None source; construction error borrows reason via reason() and Error::source(), projects single-use presence and WrapCoinsFormDescriptor across populated and empty instances, omits the secret marker in Debug/Display with canonical Display output, satisfies outer equality and single-field reason/form inequalities, and returns intact EnvelopeUnconsumedSingleUseInputs and WrapCoinsProduct values by move with constant-time content equality.
#[test]
fn validation_failure_and_construction_error_expose_secret_free_diagnostics_equality_and_recovery()
{
    // Arrange
    let validation_cases = [
        (
            EnvelopeErrorValidationFailure::UnknownIdentifierName {
                domain: EnvelopeErrorDomain::Disposition,
                unrecognized_name: "bad_disp".to_owned(),
            },
            "unrecognized identifier `bad_disp` in envelope error domain `disposition`",
        ),
        (
            EnvelopeErrorValidationFailure::UnknownWireCode {
                domain: EnvelopeErrorDomain::RefusalKind,
                wire_code: 0,
            },
            "unrecognized wire code `0` in envelope error domain `refusal_kind`",
        ),
        (
            EnvelopeErrorValidationFailure::UnconsumedSingleUseDisallowedForDisposition {
                disposition: EnvelopeDisposition::SettledPostEffectFailure,
                wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
            },
            "disposition `settled_post_effect_failure` forbids carrying unconsumed single-use wrap coins `wrap_coins_c12_mp_cat5_asset_mlwe`",
        ),
        (
            EnvelopeErrorValidationFailure::UnconsumedSingleUseDisallowedOnReplayedFailure {
                disposition: EnvelopeDisposition::ValueRefusal,
                wrap_coins_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
            },
            "replayed failure under disposition `value_refusal` forbids carrying unconsumed single-use wrap coins `wrap_coins_ml_kem_1024_pairwise_secret_sync`",
        ),
    ];
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
        }),
        secret_bytes: Some(b"CONSTRUCTION_ERR_COIN_SECRET_32!".to_vec()),
    });
    let expected_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
        }),
        secret_bytes: Some(b"CONSTRUCTION_ERR_COIN_SECRET_32!".to_vec()),
    });
    let marker_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
            build_ml_kem_1024_pairwise_wrap_coins_view(MlKem1024PairwiseWrapCoinsViewOverrides {
                transcript_digest: Some([0x42_u8; BYTES64_IDENTIFIER_BYTES]),
                hedged_mlkem_coin_m: Some(secret),
            }),
        )),
    });
    let expected_marker_coins =
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
            view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
                build_ml_kem_1024_pairwise_wrap_coins_view(
                    MlKem1024PairwiseWrapCoinsViewOverrides {
                        transcript_digest: Some([0x42_u8; BYTES64_IDENTIFIER_BYTES]),
                        hedged_mlkem_coin_m: Some(expected_secret),
                    },
                ),
            )),
        });
    let expected_reason =
        EnvelopeErrorValidationFailure::UnconsumedSingleUseDisallowedForDisposition {
            disposition: EnvelopeDisposition::AmbiguousInFlightFailure,
            wrap_coins_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
        };
    let populated_err =
        build_envelope_error_construction_error(EnvelopeErrorConstructionErrorOverrides {
            reason: Some(expected_reason.clone()),
            unconsumed_single_use_inputs: Some(EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
                marker_coins,
            )),
        });
    let outer_equal_populated_err =
        build_envelope_error_construction_error(EnvelopeErrorConstructionErrorOverrides {
            reason: Some(expected_reason.clone()),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                        ..WrapCoinsProductConstructorParamsOverrides::default()
                    },
                ),
            ),
        });
    let diff_reason_same_form_err =
        build_envelope_error_construction_error(EnvelopeErrorConstructionErrorOverrides {
            reason: Some(
                EnvelopeErrorValidationFailure::UnconsumedSingleUseDisallowedOnReplayedFailure {
                    disposition: EnvelopeDisposition::ValueRefusal,
                    wrap_coins_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                },
            ),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                        ..WrapCoinsProductConstructorParamsOverrides::default()
                    },
                ),
            ),
        });
    let same_reason_diff_form_err =
        build_envelope_error_construction_error(EnvelopeErrorConstructionErrorOverrides {
            reason: Some(expected_reason.clone()),
            unconsumed_single_use_inputs: Some(EnvelopeUnconsumedSingleUseInputs::empty()),
        });
    let empty_err =
        build_envelope_error_construction_error(EnvelopeErrorConstructionErrorOverrides {
            unconsumed_single_use_inputs: Some(EnvelopeUnconsumedSingleUseInputs::empty()),
            ..EnvelopeErrorConstructionErrorOverrides::default()
        });

    // Act
    let populated_debug = format!("{populated_err:?}");
    let populated_display = format!("{populated_err}");
    let empty_display = format!("{empty_err}");
    let std_source = populated_err
        .source()
        .and_then(|src| src.downcast_ref::<EnvelopeErrorValidationFailure>());

    // Assert
    for (failure, expected_text) in validation_cases {
        assert_eq!(failure.to_string(), expected_text);
        assert!(failure.source().is_none());
    }
    assert_eq!(populated_err.reason(), &expected_reason);
    assert!(populated_err.has_unconsumed_single_use_inputs());
    assert_eq!(
        populated_err.unconsumed_wrap_coins_form(),
        Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync)
    );
    assert_eq!(std_source, Some(&expected_reason));
    assert_eq!(populated_err, outer_equal_populated_err);
    assert_ne!(populated_err, diff_reason_same_form_err);
    assert_ne!(populated_err, same_reason_diff_form_err);
    assert_ne!(populated_err, empty_err);
    assert!(!populated_debug.contains("CONSTRUCTION_ERR_COIN_SECRET_32!"));
    assert!(!populated_display.contains("CONSTRUCTION_ERR_COIN_SECRET_32!"));
    assert_eq!(
        populated_display,
        "envelope error construction refused: disposition `ambiguous_in_flight_failure` forbids carrying unconsumed single-use wrap coins `wrap_coins_ml_kem_1024_pairwise_secret_sync` [unconsumed_wrap_coins=wrap_coins_ml_kem_1024_pairwise_secret_sync]"
    );
    assert!(!empty_err.has_unconsumed_single_use_inputs());
    assert_eq!(empty_err.unconsumed_wrap_coins_form(), None);
    assert_eq!(
        empty_display,
        "envelope error construction refused: unrecognized wire code `0` in envelope error domain `disposition`"
    );
    let recovered_bundle = outer_equal_populated_err.into_unconsumed_single_use_inputs();
    assert_eq!(
        recovered_bundle,
        build_populated_envelope_unconsumed_single_use_inputs(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                ..WrapCoinsProductConstructorParamsOverrides::default()
            }
        )
    );
    let recovered = populated_err
        .into_unconsumed_wrap_coins()
        .expect("populated construction error preserves wrap coins");
    assert_eq!(recovered, expected_marker_coins);
} // validation_failure_and_construction_error_expose_secret_free_diagnostics_equality_and_recovery
