//! Unit tests for `KdfError` outer equality, secret-free `Debug`/`Display` and `std::error::Error::source`, and `KdfErrorInvariantError` / `KdfErrorTryNewError` fidelity.

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{KDF_OUTPUT_256_BYTES, KdfIdentifier};

use super::{
    KdfDisposition, KdfError, KdfErrorCause, KdfErrorConstructorParamsOverrides, KdfErrorDomain,
    KdfErrorInvariantError, KdfErrorTryNewError, KdfErrorTryNewErrorPartsOverrides,
    KdfPostCustodyDisposition, KdfPostCustodyMemberErrorParams, KdfPreEffectDisposition,
    KdfPreEffectMemberErrorParams, KdfPreEffectProtocolRefusalKind,
    KdfPreEffectProtocolRefusalParams, KdfReceiptFormRefusalErrorParams, KdfRefusalDetail,
    KdfReplayedFailureErrorParams, KdfUnconsumedInputs, KdfUnconsumedInputsOverrides,
    KdfUnconsumedKeyInput, KdfUnselectedIdentifierErrorParams, SyntheticKdfMemberError,
    SyntheticKdfMemberErrorOverrides, build_kdf_error, build_kdf_error_try_new_error,
    build_kdf_error_try_new_error_parts, build_kdf_unconsumed_inputs,
    build_synthetic_kdf_member_error,
};

/// Covers: CR-05@v2, CR-07@v2, BRANCH-KDF-ERROR-OUTER-EQUALITY
/// Contract: KdfError PartialEq compares disposition, member, domain_profile, stage_key, outer cause (OpaqueMemberSource arm discriminant without opaque boxed-source comparison; FamilyRefusal by KdfRefusalDetail equality), and unconsumed_inputs.
/// Arrange: pairs of KdfError values with differing opaque member detail codes, matching vs differing FamilyRefusal details, cross-arm causes, and differing outer fields or unconsumed secret bytes.
/// Act: evaluate PartialEq::eq across all pairs.
/// Assert: OpaqueMemberSource errors with distinct inner detail codes compare equal, matching FamilyRefusal errors compare equal, and any outer field, cause-arm, refusal-detail, or unconsumed-input difference compares unequal.
#[test]
fn kdf_error_outer_equality_compares_fields_and_ignores_opaque_member_source_payload() {
    // Arrange
    let opaque_a = build_kdf_error(KdfErrorConstructorParamsOverrides {
        cause: Some(KdfErrorCause::OpaqueMemberSource(Box::new(
            build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
                detail_code: Some(100_u16),
                ..SyntheticKdfMemberErrorOverrides::default()
            }),
        ))),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let opaque_b_distinct_inner = build_kdf_error(KdfErrorConstructorParamsOverrides {
        cause: Some(KdfErrorCause::OpaqueMemberSource(Box::new(
            build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
                detail_code: Some(999_u16),
                ..SyntheticKdfMemberErrorOverrides::default()
            }),
        ))),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let refusal_a1 = build_kdf_error(KdfErrorConstructorParamsOverrides {
        cause: Some(KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::LiveLeaseConflict,
        )),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let refusal_a2 = build_kdf_error(KdfErrorConstructorParamsOverrides {
        cause: Some(KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::LiveLeaseConflict,
        )),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let refusal_b = build_kdf_error(KdfErrorConstructorParamsOverrides {
        cause: Some(KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::KeyPayloadMismatch,
        )),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let diff_disposition = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::PreEffectFailure),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let diff_member = build_kdf_error(KdfErrorConstructorParamsOverrides {
        member: Some(Some(KdfIdentifier::Blake3Keyed)),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let diff_domain_profile = build_kdf_error(KdfErrorConstructorParamsOverrides {
        domain_profile: Some(None),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let diff_stage_key = build_kdf_error(KdfErrorConstructorParamsOverrides {
        stage_key: Some(None),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let diff_unconsumed = build_kdf_error(KdfErrorConstructorParamsOverrides {
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let shared_secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: KDF_OUTPUT_256_BYTES,
    };
    let shared_single_use_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: shared_secret_form,
    };
    let secret_err_a = build_kdf_error(KdfErrorConstructorParamsOverrides {
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(shared_single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(shared_secret_form),
                            secret_bytes: Some(vec![0x11_u8; KDF_OUTPUT_256_BYTES]),
                        },
                    ))),
                }),
            ))),
            secondary_key: None,
        })),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let secret_err_b = build_kdf_error(KdfErrorConstructorParamsOverrides {
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(shared_single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(shared_secret_form),
                            secret_bytes: Some(vec![0x22_u8; KDF_OUTPUT_256_BYTES]),
                        },
                    ))),
                }),
            ))),
            secondary_key: None,
        })),
        ..KdfErrorConstructorParamsOverrides::default()
    });

    // Act
    let equal_pairs = [
        opaque_a == opaque_b_distinct_inner,
        refusal_a1 == refusal_a2,
    ];
    let unequal_pairs = [
        refusal_a1 == refusal_b,
        opaque_a == refusal_a1,
        refusal_a1 == opaque_a,
        opaque_a == diff_disposition,
        opaque_a == diff_member,
        opaque_a == diff_domain_profile,
        opaque_a == diff_stage_key,
        opaque_a == diff_unconsumed,
        secret_err_a == secret_err_b,
    ];

    // Assert
    assert_eq!(equal_pairs, [true, true]);
    assert_eq!(unequal_pairs, [false; 9]);
} // kdf_error_outer_equality_compares_fields_and_ignores_opaque_member_source_payload

/// Covers: CR-05@v2, CR-07@v2, BRANCH-KDF-ERROR-DEBUG-DISPLAY-AND-SOURCE
/// Contract: Debug and Display on KdfError render disposition, member, domain_profile, stage_key, cause, and unconsumed_inputs form descriptors alone without secret bytes, and Error::source returns Some on OpaqueMemberSource and None on FamilyRefusal.
/// Arrange: an OpaqueMemberSource KdfError and a FamilyRefusal KdfError each carrying unconsumed single-use inputs holding sentinel secret bytes ("KDF_ERROR_SECRET_SENTINEL_32BYTE").
/// Act: format both errors via Debug and Display and query std::error::Error::source().
/// Assert: formatted text contains canonical disposition/member/profile/form-descriptor text, omits sentinel secret bytes, and Error::source downcasts to SyntheticKdfMemberError on OpaqueMemberSource and returns None on FamilyRefusal.
#[test]
fn kdf_error_debug_display_and_error_source_are_secret_free_and_preserve_member_chain() {
    // Arrange
    let sentinel_bytes = b"KDF_ERROR_SECRET_SENTINEL_32BYTE";
    let secret_a = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        }),
        secret_bytes: Some(sentinel_bytes.to_vec()),
    });
    let secret_b = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        }),
        secret_bytes: Some(sentinel_bytes.to_vec()),
    });
    let expected_member_err = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        member: Some(KdfIdentifier::Kmac256),
        detail_code: Some(404_u16),
    });

    let opaque_error = build_kdf_error(KdfErrorConstructorParamsOverrides {
        cause: Some(KdfErrorCause::OpaqueMemberSource(Box::new(
            expected_member_err.clone(),
        ))),
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                        secret_form: secret_a.form_descriptor(),
                    }),
                    material: Some(SingleUseMaterial::Secret(secret_a)),
                }),
            ))),
            secondary_key: None,
        })),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let refusal_error = build_kdf_error(KdfErrorConstructorParamsOverrides {
        member: Some(None),
        domain_profile: Some(None),
        stage_key: Some(None),
        cause: Some(KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::AlreadyClaimedSingleUseOutput,
        )),
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                        secret_form: secret_b.form_descriptor(),
                    }),
                    material: Some(SingleUseMaterial::Secret(secret_b)),
                }),
            ))),
            secondary_key: None,
        })),
        ..KdfErrorConstructorParamsOverrides::default()
    });

    // Act
    let opaque_debug = format!("{opaque_error:?}");
    let opaque_display = format!("{opaque_error}");
    let opaque_source = opaque_error
        .source()
        .and_then(|src| src.downcast_ref::<SyntheticKdfMemberError>());
    let refusal_debug = format!("{refusal_error:?}");
    let refusal_display = format!("{refusal_error}");
    let refusal_source_is_none = refusal_error.source().is_none();

    // Assert
    assert!(opaque_display.contains("value_refusal"));
    assert!(opaque_display.contains("kmac256"));
    assert!(opaque_display.contains("publisher_root"));
    assert!(opaque_display.contains("wrapping_key"));
    assert_eq!(opaque_source, Some(&expected_member_err));
    assert!(refusal_display.contains("already_claimed_single_use_output"));
    assert!(refusal_source_is_none);
    assert!(!opaque_debug.contains("KDF_ERROR_SECRET_SENTINEL"));
    assert!(!opaque_display.contains("KDF_ERROR_SECRET_SENTINEL"));
    assert!(!refusal_debug.contains("KDF_ERROR_SECRET_SENTINEL"));
    assert!(!refusal_display.contains("KDF_ERROR_SECRET_SENTINEL"));
} // kdf_error_debug_display_and_error_source_are_secret_free_and_preserve_member_chain

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-05@v2, CR-07@v2, BRANCH-INVARIANT-AND-TRY-NEW-ERROR-FIDELITY@v2
/// Contract: KdfErrorInvariantError and KdfErrorTryNewError format secret-free diagnostics, implement Error::source (None and Some(&reason)), compare equality accurately, satisfy Send + Sync + 'static across all error and parameter carriers, and recover unconsumed single-use inputs via into_parts and into_unconsumed_inputs.
/// Arrange: all six KdfErrorInvariantError variants (with sentinel string on UnknownIdentifierName) and built KdfErrorTryNewError instances carrying sentinel secret bytes in unconsumed_inputs.
/// Act: format Debug and Display, inspect Error::source(), compare PartialEq::eq, verify Send + Sync + 'static bounds, and consume KdfErrorTryNewError via into_parts() and into_unconsumed_inputs().
/// Assert: KdfErrorInvariantError Display omits raw unrecognized_name text while Error::source returns None, KdfErrorTryNewError Display and Debug omit sentinel secret bytes while Error::source returns Some(&reason), equality distinguishes both reason and unconsumed_inputs, and single-use wrappers are recovered intact.
#[test]
fn invariant_and_try_new_errors_preserve_secret_free_formatting_source_chain_equality_and_recovery()
{
    // Arrange
    assert_send_sync_static::<KdfError>();
    assert_send_sync_static::<KdfErrorCause>();
    assert_send_sync_static::<KdfUnconsumedKeyInput>();
    assert_send_sync_static::<KdfUnconsumedInputs>();
    assert_send_sync_static::<KdfErrorInvariantError>();
    assert_send_sync_static::<KdfErrorTryNewError>();
    assert_send_sync_static::<SyntheticKdfMemberError>();
    assert_send_sync_static::<KdfPreEffectDisposition>();
    assert_send_sync_static::<KdfPostCustodyDisposition>();
    assert_send_sync_static::<KdfPreEffectProtocolRefusalKind>();
    assert_send_sync_static::<KdfUnselectedIdentifierErrorParams>();
    assert_send_sync_static::<KdfReceiptFormRefusalErrorParams>();
    assert_send_sync_static::<KdfPreEffectProtocolRefusalParams>();
    assert_send_sync_static::<KdfReplayedFailureErrorParams>();
    assert_send_sync_static::<KdfPreEffectMemberErrorParams>();
    assert_send_sync_static::<KdfPostCustodyMemberErrorParams>();

    let invariant_variants = [
        KdfErrorInvariantError::UnknownIdentifierName {
            domain: KdfErrorDomain::Disposition,
            unrecognized_name: "BOUNDARY_SENTINEL_SECRET".to_owned(),
        },
        KdfErrorInvariantError::UnknownWireCode {
            domain: KdfErrorDomain::RefusalKind,
            wire_code: 0_u8,
        },
        KdfErrorInvariantError::MissingMemberForOpaqueSource,
        KdfErrorInvariantError::MemberPresentOnUnselectedIdentifier {
            member: KdfIdentifier::Kmac256,
            unselected: KdfIdentifier::Blake3Keyed,
        },
        KdfErrorInvariantError::UnconsumedInputsForbiddenForDisposition {
            disposition: KdfDisposition::AmbiguousInFlightFailure,
        },
        KdfErrorInvariantError::UnconsumedInputsForbiddenOnReplayedFailure,
    ];

    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        }),
        secret_bytes: Some(b"TRY_NEW_ERR_SECRET_SENTINEL_32B!".to_vec()),
    });
    let try_new_err = build_kdf_error_try_new_error(KdfErrorTryNewErrorPartsOverrides {
        reason: Some(KdfErrorInvariantError::UnconsumedInputsForbiddenOnReplayedFailure),
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                        secret_form: secret.form_descriptor(),
                    }),
                    material: Some(SingleUseMaterial::Secret(secret)),
                }),
            ))),
            secondary_key: None,
        })),
    });
    let matching_default_a =
        build_kdf_error_try_new_error(KdfErrorTryNewErrorPartsOverrides::default());
    let matching_default_b =
        build_kdf_error_try_new_error(KdfErrorTryNewErrorPartsOverrides::default());
    let differing_reason = build_kdf_error_try_new_error(KdfErrorTryNewErrorPartsOverrides {
        reason: Some(KdfErrorInvariantError::UnconsumedInputsForbiddenOnReplayedFailure),
        unconsumed_inputs: None,
    });
    let differing_unconsumed = build_kdf_error_try_new_error(KdfErrorTryNewErrorPartsOverrides {
        reason: None,
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
    });
    let expected_parts =
        build_kdf_error_try_new_error_parts(KdfErrorTryNewErrorPartsOverrides::default());

    // Act
    let invariant_summaries =
        invariant_variants.map(|err| (err.to_string(), err.source().is_none()));
    let try_new_debug = format!("{try_new_err:?}");
    let try_new_display = format!("{try_new_err}");
    let try_new_reason = try_new_err.reason().clone();
    let try_new_count = try_new_err.unconsumed_inputs().count();
    let try_new_source = try_new_err
        .source()
        .and_then(|src| src.downcast_ref::<KdfErrorInvariantError>())
        .cloned();
    let recovered_count = try_new_err.into_unconsumed_inputs().count();
    let default_eq = matching_default_a == matching_default_b;
    let reason_neq = matching_default_a != differing_reason;
    let unconsumed_neq = matching_default_a != differing_unconsumed;
    let decomposed_parts = matching_default_a.into_parts();

    // Assert
    for (rendered, source_is_none) in invariant_summaries {
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("BOUNDARY_SENTINEL_SECRET"));
        assert!(source_is_none);
    }
    assert!(!try_new_debug.contains("TRY_NEW_ERR_SECRET_SENTINEL"));
    assert!(!try_new_display.contains("TRY_NEW_ERR_SECRET_SENTINEL"));
    assert!(try_new_display.contains("holder_seed"));
    assert_eq!(
        try_new_reason,
        KdfErrorInvariantError::UnconsumedInputsForbiddenOnReplayedFailure
    );
    assert_eq!(try_new_count, 1_usize);
    assert_eq!(
        try_new_source,
        Some(KdfErrorInvariantError::UnconsumedInputsForbiddenOnReplayedFailure)
    );
    assert_eq!(recovered_count, 1_usize);
    assert!(default_eq);
    assert!(reason_neq);
    assert!(unconsumed_neq);
    assert_eq!(decomposed_parts, expected_parts);
} // invariant_and_try_new_errors_preserve_secret_free_formatting_source_chain_equality_and_recovery
