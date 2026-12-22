//! Unit tests proving `ConsumptionStageError` cause inspection and single-use move recovery for [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{
    ConsumptionDecryptSingleUseInputs, MemoryOnlySingleUseDecryptSecretParamsOverrides,
    build_memory_only_single_use_decrypt_secret,
};

use super::interface::{ConsumptionStageDisposition, ConsumptionStageRefusalDetail};
use super::mock::{
    ConsumptionStageMemberErrorParamsOverrides, ConsumptionStageRefusalErrorParamsOverrides,
    build_consumption_stage_member_error, build_consumption_stage_refusal_error,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct AlphaMemberError {
    detail: &'static str,
}

impl Display for AlphaMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "alpha member failure: {}", self.detail)
    }
}

impl Error for AlphaMemberError {}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BetaMemberError {
    detail: &'static str,
}

impl Display for BetaMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "beta member failure: {}", self.detail)
    }
}

impl Error for BetaMemberError {}

/// Covers: EC-03, XA-04, BRANCH-ERROR-INSPECT-REFUSAL-CAUSE
/// Contract: a refusal-backed `ConsumptionStageError` exposes `Some(&detail)` and reports no opaque member source across all source accessors.
/// Arrange: a refusal-backed `ConsumptionStageError` carrying `AttemptDenied`.
/// Act: inspect `refusal_detail`, `has_member_source`, `member_source`, `downcast_member_source::<AlphaMemberError>`, and `Error::source`.
/// Assert: `refusal_detail` returns `Some(&AttemptDenied)`, `has_member_source` returns `false`, and all source accessors return `None`.
#[test]
fn refusal_error_inspection_exposes_detail_and_no_member_source() {
    // Arrange
    let error =
        build_consumption_stage_refusal_error(ConsumptionStageRefusalErrorParamsOverrides {
            detail: Some(ConsumptionStageRefusalDetail::AttemptDenied),
            ..Default::default()
        });

    // Act
    let detail = error.refusal_detail();
    let has_member = error.has_member_source();
    let member_ref = error.member_source();
    let downcast = error.downcast_member_source::<AlphaMemberError>();
    let std_source = error.source();

    // Assert
    assert_eq!(detail, Some(&ConsumptionStageRefusalDetail::AttemptDenied));
    assert!(!has_member);
    assert!(member_ref.is_none());
    assert!(downcast.is_none());
    assert!(std_source.is_none());
} // refusal_error_inspection_exposes_detail_and_no_member_source

/// Covers: XA-04, BRANCH-ERROR-INSPECT-MEMBER-SOURCE-MATCH
/// Contract: a member-source-backed `ConsumptionStageError` exposes the opaque source by reference and recovers `&E` when the concrete type matches `E`.
/// Arrange: a `ConsumptionStageError` carrying `AlphaMemberError`.
/// Act: inspect `refusal_detail`, `has_member_source`, `member_source`, `Error::source`, and `downcast_member_source::<AlphaMemberError>`.
/// Assert: `refusal_detail` is `None`, `has_member_source` is `true`, `member_source` and `Error::source` are `Some`, and `downcast_member_source` returns `Some(&AlphaMemberError)`.
#[test]
fn member_source_error_inspection_downcasts_matching_concrete_type() {
    // Arrange
    let expected = AlphaMemberError {
        detail: "quorum-read-timeout",
    };
    let error = build_consumption_stage_member_error(
        Box::new(expected.clone()),
        ConsumptionStageMemberErrorParamsOverrides::default(),
    );

    // Act
    let detail = error.refusal_detail();
    let has_member = error.has_member_source();
    let member_display = error.member_source().map(ToString::to_string);
    let std_source_display = error.source().map(ToString::to_string);
    let downcast = error.downcast_member_source::<AlphaMemberError>();

    // Assert
    assert!(detail.is_none());
    assert!(has_member);
    assert_eq!(
        member_display.as_deref(),
        Some("alpha member failure: quorum-read-timeout")
    );
    assert_eq!(
        std_source_display.as_deref(),
        Some("alpha member failure: quorum-read-timeout")
    );
    assert_eq!(downcast, Some(&expected));
} // member_source_error_inspection_downcasts_matching_concrete_type

/// Covers: XA-04, BRANCH-ERROR-INSPECT-MEMBER-SOURCE-MISMATCH
/// Contract: `downcast_member_source::<E>` returns `None` when the carried opaque source type differs from `E`, while `has_member_source`, `member_source`, and `Error::source` remain intact.
/// Arrange: a `ConsumptionStageError` carrying `AlphaMemberError`.
/// Act: invoke `downcast_member_source::<BetaMemberError>` alongside `has_member_source`, `member_source`, and `Error::source`.
/// Assert: downcast returns `None` while `has_member_source` is `true` and `member_source`/`Error::source` remain `Some`.
#[test]
fn member_source_error_inspection_returns_none_on_type_mismatch_while_preserving_source() {
    // Arrange
    let error = build_consumption_stage_member_error(
        Box::new(AlphaMemberError {
            detail: "envelope-unwrap",
        }),
        ConsumptionStageMemberErrorParamsOverrides::default(),
    );

    // Act
    let wrong_type = error.downcast_member_source::<BetaMemberError>();
    let has_member = error.has_member_source();
    let member_ref = error.member_source();
    let std_source = error.source();

    // Assert
    assert!(wrong_type.is_none());
    assert!(has_member);
    assert!(member_ref.is_some());
    assert!(std_source.is_some());
} // member_source_error_inspection_returns_none_on_type_mismatch_while_preserving_source

/// Covers: CR-07, EC-08, BRANCH-SINGLE-USE-RECOVERY-NON-EMPTY
/// Contract: a `ConsumptionStageError` carrying multiple single-use inputs preserves caller input slot order (including repeated descriptors), reports exact count, and moves the exact wrappers out.
/// Arrange: three ordered single-use inputs `[PieceGroupKey, DerivedKeyMaterial, PieceGroupKey]` attached to a `PreEffectFailure` refusal error.
/// Act: read `unconsumed_single_use_input_forms`, `unconsumed_single_use_input_count`, and extract via `into_unconsumed_single_use_inputs`.
/// Assert: ordered forms and count match 1-to-1 and extracted inputs equal freshly built counterparts via test-only constant-time equality.
#[test]
fn single_use_recovery_non_empty_preserves_order_repeated_descriptors_and_content() {
    // Arrange
    let piece_secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let piece_form = SingleUseFormDescriptor::Unscoped {
        secret_form: piece_secret_form,
    };
    let derived_secret_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 32,
    };
    let derived_form = SingleUseFormDescriptor::Unscoped {
        secret_form: derived_secret_form,
    };
    let k1 = *b"FIRST_PIECE_GROUP_KEY_32_BYTES!!";
    let k2 = *b"DERIVED_KEY_MATERIAL_32_BYTES!!!";
    let k3 = *b"THIRD_PIECE_GROUP_KEY_32_BYTES!!";
    let inputs = vec![
        ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
            build_memory_only_single_use_decrypt_secret(
                MemoryOnlySingleUseDecryptSecretParamsOverrides {
                    wrapper: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(piece_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(piece_secret_form),
                                    secret_bytes: Some(k1.to_vec()),
                                },
                            ))),
                        },
                    )),
                },
            ),
        ),
        ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
            build_memory_only_single_use_decrypt_secret(
                MemoryOnlySingleUseDecryptSecretParamsOverrides {
                    wrapper: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(derived_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(derived_secret_form),
                                    secret_bytes: Some(k2.to_vec()),
                                },
                            ))),
                        },
                    )),
                },
            ),
        ),
        ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
            build_memory_only_single_use_decrypt_secret(
                MemoryOnlySingleUseDecryptSecretParamsOverrides {
                    wrapper: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(piece_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(piece_secret_form),
                                    secret_bytes: Some(k3.to_vec()),
                                },
                            ))),
                        },
                    )),
                },
            ),
        ),
    ];
    let expected_forms = vec![piece_form, derived_form, piece_form];
    let error =
        build_consumption_stage_refusal_error(ConsumptionStageRefusalErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(inputs),
            ..Default::default()
        });

    // Act
    let actual_forms = error.unconsumed_single_use_input_forms();
    let count = error.unconsumed_single_use_input_count();
    let recovered = error.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(count, 3);
    assert_eq!(actual_forms, expected_forms);
    assert_eq!(actual_forms[0], actual_forms[2]);
    assert_eq!(
        recovered,
        vec![
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                build_memory_only_single_use_decrypt_secret(
                    MemoryOnlySingleUseDecryptSecretParamsOverrides {
                        wrapper: Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(piece_form),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(piece_secret_form),
                                        secret_bytes: Some(k1.to_vec()),
                                    },
                                ))),
                            },
                        )),
                    },
                ),
            ),
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                build_memory_only_single_use_decrypt_secret(
                    MemoryOnlySingleUseDecryptSecretParamsOverrides {
                        wrapper: Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(derived_form),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(derived_secret_form),
                                        secret_bytes: Some(k2.to_vec()),
                                    },
                                ))),
                            },
                        )),
                    },
                ),
            ),
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                build_memory_only_single_use_decrypt_secret(
                    MemoryOnlySingleUseDecryptSecretParamsOverrides {
                        wrapper: Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(piece_form),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(piece_secret_form),
                                        secret_bytes: Some(k3.to_vec()),
                                    },
                                ))),
                            },
                        )),
                    },
                ),
            ),
        ]
    );
} // single_use_recovery_non_empty_preserves_order_repeated_descriptors_and_content

/// Covers: CR-07, BRANCH-SINGLE-USE-RECOVERY-EMPTY
/// Contract: a `ConsumptionStageError` carrying zero single-use inputs reports empty forms, zero count, and yields an empty vector on extraction.
/// Arrange: a refusal-backed `ConsumptionStageError` with zero single-use inputs.
/// Act: read `unconsumed_single_use_input_forms`, `unconsumed_single_use_input_count`, and extract via `into_unconsumed_single_use_inputs`.
/// Assert: forms are empty, count is `0`, and extracted vector is empty.
#[test]
fn single_use_recovery_empty_returns_empty_forms_zero_count_and_empty_vec() {
    // Arrange
    let error =
        build_consumption_stage_refusal_error(ConsumptionStageRefusalErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(Vec::new()),
            ..Default::default()
        });

    // Act
    let forms = error.unconsumed_single_use_input_forms();
    let count = error.unconsumed_single_use_input_count();
    let recovered = error.into_unconsumed_single_use_inputs();

    // Assert
    assert!(forms.is_empty());
    assert_eq!(count, 0);
    assert!(recovered.is_empty());
} // single_use_recovery_empty_returns_empty_forms_zero_count_and_empty_vec
