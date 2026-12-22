//! Unit tests proving `ConsumptionStageErrorBuildError` recovery and outer equality for [`super`].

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

use super::interface::{
    ConsumptionStageDisposition, ConsumptionStageErrorValidationError,
    ConsumptionStageRefusalDetailKind,
};
use super::mock::{
    ConsumptionStageErrorBuildErrorOverrides, build_consumption_stage_error_build_error,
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

/// Covers: CR-07, BRANCH-BUILD-ERROR-RECOVERY
/// Contract: `ConsumptionStageErrorBuildError` exposes `reason`, `Error::source()`, ordered single-use forms, opaque source downcasting, `into_unconsumed_single_use_inputs`, and `into_parts` without losing moved values.
/// Arrange: two build errors constructed via `build_consumption_stage_error_build_error`, one with a returned `AlphaMemberError` and single-use input and one default without a returned source.
/// Act: inspect accessors, check `Error::source()`, downcast matching and mismatching types, and unpack via `into_unconsumed_single_use_inputs` and `into_parts`.
/// Assert: every accessor and unpacked field preserves exact reason, source, and single-use wrapper values.
#[test]
fn build_error_recovery_exposes_reason_source_and_moves_inputs_intact() {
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
    let key = *b"BUILD_ERROR_RECOVERY_32_BYTES!!!";
    let expected_reason =
        ConsumptionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
            disposition: ConsumptionStageDisposition::AmbiguousInFlightFailure,
            detail_kind: None,
        };
    let expected_default_reason =
        ConsumptionStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
            disposition: ConsumptionStageDisposition::SettledPostEffectFailure,
            detail_kind: ConsumptionStageRefusalDetailKind::ReceiptFormRefusal,
        };
    let expected_source = AlphaMemberError {
        detail: "returned-from-build",
    };
    let with_source =
        build_consumption_stage_error_build_error(ConsumptionStageErrorBuildErrorOverrides {
            reason: Some(expected_reason.clone()),
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(piece_form),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(piece_secret_form),
                                                secret_bytes: Some(key.to_vec()),
                                            },
                                        ),
                                    )),
                                },
                            )),
                        },
                    ),
                ),
            ]),
            returned_source: Some(Some(Box::new(expected_source.clone()))),
        });
    let default_without_source =
        build_consumption_stage_error_build_error(ConsumptionStageErrorBuildErrorOverrides {
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(derived_form),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(derived_secret_form),
                                                secret_bytes: Some(key.to_vec()),
                                            },
                                        ),
                                    )),
                                },
                            )),
                        },
                    ),
                ),
            ]),
            ..Default::default()
        });

    // Act
    let inspected_reason = with_source.reason().clone();
    let has_src = with_source.has_returned_source();
    let matched_src = with_source
        .downcast_returned_source::<AlphaMemberError>()
        .cloned();
    let mismatched_src = with_source
        .downcast_returned_source::<BetaMemberError>()
        .cloned();
    let source_display = with_source.source().map(ToString::to_string);
    let forms = with_source.unconsumed_single_use_input_forms();
    let parts = with_source.into_parts();
    let default_reason = default_without_source.reason().clone();
    let default_has_src = default_without_source.has_returned_source();
    let default_downcast = default_without_source
        .downcast_returned_source::<AlphaMemberError>()
        .cloned();
    let recovered_default_inputs = default_without_source.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(inspected_reason, expected_reason);
    assert_eq!(parts.reason, expected_reason);
    assert!(has_src);
    assert_eq!(matched_src, Some(expected_source.clone()));
    assert!(mismatched_src.is_none());
    assert_eq!(source_display, Some(expected_reason.to_string()));
    assert_eq!(forms, vec![piece_form]);
    assert_eq!(
        parts.unconsumed_single_use_inputs,
        vec![ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
            build_memory_only_single_use_decrypt_secret(
                MemoryOnlySingleUseDecryptSecretParamsOverrides {
                    wrapper: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(piece_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(piece_secret_form),
                                    secret_bytes: Some(key.to_vec()),
                                },
                            ))),
                        },
                    )),
                },
            ),
        )]
    );
    assert_eq!(
        parts
            .returned_source
            .as_ref()
            .and_then(|err| err.downcast_ref::<AlphaMemberError>()),
        Some(&expected_source)
    );
    assert_eq!(default_reason, expected_default_reason);
    assert!(!default_has_src);
    assert!(default_downcast.is_none());
    assert_eq!(
        recovered_default_inputs,
        vec![ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
            build_memory_only_single_use_decrypt_secret(
                MemoryOnlySingleUseDecryptSecretParamsOverrides {
                    wrapper: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(derived_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(derived_secret_form),
                                    secret_bytes: Some(key.to_vec()),
                                },
                            ))),
                        },
                    )),
                },
            ),
        )]
    );
} // build_error_recovery_exposes_reason_source_and_moves_inputs_intact

/// Covers: CR-07, BRANCH-BUILD-ERROR-OUTER-EQUALITY
/// Contract: `ConsumptionStageErrorBuildError` `PartialEq` compares `reason`, `has_returned_source()`, and ordered single-use form descriptors while ignoring opaque returned-source identity.
/// Arrange: two build errors with identical reason/forms and distinct opaque returned sources, plus variants differing in `reason`, `has_returned_source()`, or single-use form order.
/// Act: compare each pair via `PartialEq::eq`.
/// Assert: identical reason, presence of returned source, and ordered forms compare equal regardless of opaque source type; any difference compares unequal.
#[test]
fn build_error_outer_equality_compares_reason_source_presence_and_ordered_forms() {
    // Arrange
    let derived_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        },
    };
    let base_reason =
        ConsumptionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
            disposition: ConsumptionStageDisposition::SettledPostEffectFailure,
            detail_kind: None,
        };
    let left =
        build_consumption_stage_error_build_error(ConsumptionStageErrorBuildErrorOverrides {
            reason: Some(base_reason.clone()),
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides::default(),
                    ),
                ),
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(derived_form),
                                    material: None,
                                },
                            )),
                        },
                    ),
                ),
            ]),
            returned_source: Some(Some(Box::new(AlphaMemberError { detail: "left" }))),
        });
    let right_different_opaque_source =
        build_consumption_stage_error_build_error(ConsumptionStageErrorBuildErrorOverrides {
            reason: Some(base_reason.clone()),
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides::default(),
                    ),
                ),
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(derived_form),
                                    material: None,
                                },
                            )),
                        },
                    ),
                ),
            ]),
            returned_source: Some(Some(Box::new(BetaMemberError { detail: "right" }))),
        });
    let without_source =
        build_consumption_stage_error_build_error(ConsumptionStageErrorBuildErrorOverrides {
            reason: Some(base_reason.clone()),
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides::default(),
                    ),
                ),
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(derived_form),
                                    material: None,
                                },
                            )),
                        },
                    ),
                ),
            ]),
            returned_source: Some(None),
        });
    let reversed_forms =
        build_consumption_stage_error_build_error(ConsumptionStageErrorBuildErrorOverrides {
            reason: Some(base_reason),
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(derived_form),
                                    material: None,
                                },
                            )),
                        },
                    ),
                ),
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides::default(),
                    ),
                ),
            ]),
            returned_source: Some(Some(Box::new(AlphaMemberError { detail: "left" }))),
        });
    let different_reason =
        build_consumption_stage_error_build_error(ConsumptionStageErrorBuildErrorOverrides {
            reason: Some(
                ConsumptionStageErrorValidationError::SingleUseInputCountExceedsMaximum {
                    actual_count: 1_025,
                    max_count: 1_024,
                },
            ),
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides::default(),
                    ),
                ),
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(derived_form),
                                    material: None,
                                },
                            )),
                        },
                    ),
                ),
            ]),
            returned_source: Some(Some(Box::new(AlphaMemberError { detail: "left" }))),
        });

    // Act & Assert
    assert_eq!(left, right_different_opaque_source);
    assert_ne!(left, without_source);
    assert_ne!(left, reversed_forms);
    assert_ne!(left, different_reason);
} // build_error_outer_equality_compares_reason_source_presence_and_ordered_forms
