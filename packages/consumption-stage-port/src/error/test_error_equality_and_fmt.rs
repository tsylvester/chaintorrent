//! Unit tests proving `ConsumptionStageError` outer equality across refusal-backed and member-source-backed errors in [`super`].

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
    ConsumptionDecryptSingleUseInputs, ConsumptionOperationKind,
    MemoryOnlySingleUseDecryptSecretParamsOverrides, build_memory_only_single_use_decrypt_secret,
};

use super::interface::{
    ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
    ConsumptionStageRefusalDetail,
};
use super::mock::{
    ConsumptionStageMemberErrorParamsOverrides, ConsumptionStageRefusalErrorParamsOverrides,
    build_consumption_stage_member_error, build_consumption_stage_refusal_error,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct AlphaDiagError {
    detail: &'static str,
}

impl Display for AlphaDiagError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "alpha member failure: {}", self.detail)
    }
}

impl Error for AlphaDiagError {}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BetaDiagError {
    detail: &'static str,
}

impl Display for BetaDiagError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "beta member failure: {}", self.detail)
    }
}

impl Error for BetaDiagError {}

/// Covers: EC-03, CR-07, BRANCH-ERROR-OUTER-EQUALITY-REFUSAL
/// Contract: refusal-backed `ConsumptionStageError` equality compares outer fields, refusal detail, and ordered single-use form descriptors, and always differs from a member-source error.
/// Arrange: identical refusal errors, a refusal error with a different detail, one with different single-use form order, and a member-source error with identical outer metadata.
/// Act: compare each pair via `PartialEq::eq`.
/// Assert: identical refusal errors are equal even when carried secret bytes differ (form descriptors match), while differing detail, form order, or Refusal-vs-MemberSource arm are unequal.
#[test]
fn error_outer_equality_for_refusal_compares_fields_detail_forms_and_cause_arm() {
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
    let k_b = *b"KEY_BYTES_B_FOR_OUTER_EQ_32BYTES";
    let base = build_consumption_stage_refusal_error(ConsumptionStageRefusalErrorParamsOverrides {
        disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
        operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
        failed_capability: Some(ConsumptionFailedCapability::StreamingDecryption),
        recovery_action: Some(ConsumptionRecoveryAction::ReFetchAuthenticatedObjectAndSidecar),
        detail: Some(ConsumptionStageRefusalDetail::AttemptDenied),
        unconsumed_single_use_inputs: Some(vec![
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                build_memory_only_single_use_decrypt_secret(
                    MemoryOnlySingleUseDecryptSecretParamsOverrides {
                        wrapper: Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(piece_form),
                                material: None,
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
                                material: None,
                            },
                        )),
                    },
                ),
            ),
        ]),
    });
    let matching_outer =
        build_consumption_stage_refusal_error(ConsumptionStageRefusalErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
            failed_capability: Some(ConsumptionFailedCapability::StreamingDecryption),
            recovery_action: Some(ConsumptionRecoveryAction::ReFetchAuthenticatedObjectAndSidecar),
            detail: Some(ConsumptionStageRefusalDetail::AttemptDenied),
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
                                                secret_bytes: Some(k_b.to_vec()),
                                            },
                                        ),
                                    )),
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
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(derived_secret_form),
                                                secret_bytes: Some(k_b.to_vec()),
                                            },
                                        ),
                                    )),
                                },
                            )),
                        },
                    ),
                ),
            ]),
        });
    let reversed_forms =
        build_consumption_stage_refusal_error(ConsumptionStageRefusalErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
            failed_capability: Some(ConsumptionFailedCapability::StreamingDecryption),
            recovery_action: Some(ConsumptionRecoveryAction::ReFetchAuthenticatedObjectAndSidecar),
            detail: Some(ConsumptionStageRefusalDetail::AttemptDenied),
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
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(piece_form),
                                    material: None,
                                },
                            )),
                        },
                    ),
                ),
            ]),
        });
    let different_detail =
        build_consumption_stage_refusal_error(ConsumptionStageRefusalErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
            failed_capability: Some(ConsumptionFailedCapability::StreamingDecryption),
            recovery_action: Some(ConsumptionRecoveryAction::ReFetchAuthenticatedObjectAndSidecar),
            detail: Some(ConsumptionStageRefusalDetail::KeyPayloadMismatch),
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(piece_form),
                                    material: None,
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
                                    material: None,
                                },
                            )),
                        },
                    ),
                ),
            ]),
        });
    let member_with_same_outer = build_consumption_stage_member_error(
        Box::new(AlphaDiagError {
            detail: "same-outer",
        }),
        ConsumptionStageMemberErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
            failed_capability: Some(ConsumptionFailedCapability::StreamingDecryption),
            recovery_action: Some(ConsumptionRecoveryAction::ReFetchAuthenticatedObjectAndSidecar),
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(piece_form),
                                    material: None,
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
                                    material: None,
                                },
                            )),
                        },
                    ),
                ),
            ]),
        },
    );

    // Act & Assert
    assert_eq!(base, matching_outer);
    assert_ne!(base, reversed_forms);
    assert_ne!(base, different_detail);
    assert_ne!(base, member_with_same_outer);
} // error_outer_equality_for_refusal_compares_fields_detail_forms_and_cause_arm

/// Covers: XA-04, CR-07, BRANCH-ERROR-OUTER-EQUALITY-MEMBER-SOURCE
/// Contract: member-source `ConsumptionStageError` equality compares outer fields and ordered single-use form descriptors while ignoring opaque member-source identity.
/// Arrange: two member-source errors holding distinct concrete source types (`AlphaDiagError` vs `BetaDiagError`) with identical outer fields and single-use forms, plus one with a different capability.
/// Act: compare both pairs via `PartialEq::eq`.
/// Assert: identical outer fields and forms compare equal across distinct opaque sources, while differing capability compares unequal.
#[test]
fn error_outer_equality_for_member_source_ignores_opaque_source_identity() {
    // Arrange
    let alpha_error = build_consumption_stage_member_error(
        Box::new(AlphaDiagError { detail: "alpha" }),
        ConsumptionStageMemberErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides::default(),
                    ),
                ),
            ]),
            ..Default::default()
        },
    );
    let beta_error = build_consumption_stage_member_error(
        Box::new(BetaDiagError { detail: "beta" }),
        ConsumptionStageMemberErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides::default(),
                    ),
                ),
            ]),
            ..Default::default()
        },
    );
    let different_capability = build_consumption_stage_member_error(
        Box::new(AlphaDiagError { detail: "alpha" }),
        ConsumptionStageMemberErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            failed_capability: Some(ConsumptionFailedCapability::EnvelopeUnwrap),
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides::default(),
                    ),
                ),
            ]),
            ..Default::default()
        },
    );

    // Act & Assert
    assert_eq!(alpha_error, beta_error);
    assert_ne!(alpha_error, different_capability);
} // error_outer_equality_for_member_source_ignores_opaque_source_identity
