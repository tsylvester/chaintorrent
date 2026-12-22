//! Unit tests proving `ConsumptionStageError::try_from_member_source` validation, single-use count/recovery gating, and move preservation of opaque sources and single-use inputs for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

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
    ConsumptionDecryptSingleUseInputs, ConsumptionOperationKind, MAX_DECRYPT_PIECE_RANGE_COUNT,
    MemoryOnlySingleUseDecryptSecretParamsOverrides, build_memory_only_single_use_decrypt_secret,
};

use super::interface::{
    ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
    ConsumptionStageError, ConsumptionStageErrorValidationError,
};
use super::mock::{
    ConsumptionStageMemberErrorParamsOverrides, build_consumption_stage_member_error,
    build_consumption_stage_member_error_params,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct SyntheticMemberError {
    code: u16,
    label: &'static str,
}

impl Display for SyntheticMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "synthetic member error #{}: {}", self.code, self.label)
    }
}

impl Error for SyntheticMemberError {}

/// Covers: CR-07, BRANCH-ERROR-FROM-MEMBER-SOURCE-SINGLE-USE-FORBIDDEN
/// Contract: `try_from_member_source` forbids carrying single-use inputs on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`, returning both moved single-use inputs and `Some(source)` intact.
/// Arrange: `SettledPostEffectFailure` and `AmbiguousInFlightFailure` member-source params carrying a `SyntheticMemberError` and a tagged single-use input.
/// Act: invoke `ConsumptionStageError::try_from_member_source` for both dispositions.
/// Assert: both return `SingleUseInputsForbiddenForDispositionOrDetail { disposition, detail_kind: None }`, `has_returned_source() == true`, exact downcasted `SyntheticMemberError`, and exact recovered single-use input.
#[test]
fn try_from_member_source_forbids_single_use_inputs_on_settled_or_ambiguous_and_returns_source() {
    // Arrange
    let secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let cases = [
        (
            "settled_post_effect_member_error",
            ConsumptionStageDisposition::SettledPostEffectFailure,
            101_u16,
            0x61_u8,
        ),
        (
            "ambiguous_in_flight_member_error",
            ConsumptionStageDisposition::AmbiguousInFlightFailure,
            102_u16,
            0x62_u8,
        ),
    ];

    // Act & Assert
    for (case_name, disposition, code, fill_byte) in cases {
        let expected_source = SyntheticMemberError {
            code,
            label: "member-failure",
        };
        let input = ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
            build_memory_only_single_use_decrypt_secret(
                MemoryOnlySingleUseDecryptSecretParamsOverrides {
                    wrapper: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(single_use_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(vec![fill_byte; 32]),
                                },
                            ))),
                        },
                    )),
                },
            ),
        );
        let expected_input = ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
            build_memory_only_single_use_decrypt_secret(
                MemoryOnlySingleUseDecryptSecretParamsOverrides {
                    wrapper: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(single_use_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(vec![fill_byte; 32]),
                                },
                            ))),
                        },
                    )),
                },
            ),
        );
        let params = build_consumption_stage_member_error_params(
            Box::new(expected_source.clone()),
            ConsumptionStageMemberErrorParamsOverrides {
                disposition: Some(disposition),
                unconsumed_single_use_inputs: Some(vec![input]),
                ..Default::default()
            },
        );
        let build_err = ConsumptionStageError::try_from_member_source(params)
            .expect_err("settled/ambiguous member errors forbid single-use inputs");
        assert_eq!(
            build_err.reason(),
            &ConsumptionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
                disposition,
                detail_kind: None,
            },
            "case {case_name}"
        );
        assert!(build_err.has_returned_source(), "case {case_name}");
        assert_eq!(
            build_err.downcast_returned_source::<SyntheticMemberError>(),
            Some(&expected_source),
            "case {case_name}"
        );
        let parts = build_err.into_parts();
        assert_eq!(
            parts.unconsumed_single_use_inputs,
            vec![expected_input],
            "case {case_name}"
        );
        let returned_source = parts
            .returned_source
            .expect("returned opaque member source is preserved");
        assert_eq!(
            returned_source.downcast_ref::<SyntheticMemberError>(),
            Some(&expected_source),
            "case {case_name}"
        );
    }
} // try_from_member_source_forbids_single_use_inputs_on_settled_or_ambiguous_and_returns_source

/// Covers: CR-07, BRANCH-ERROR-FROM-MEMBER-SOURCE-SINGLE-USE-COUNT-EXCEEDS-MAX
/// Contract: `try_from_member_source` refuses `unconsumed_single_use_inputs.len() > 1_024` while returning all moved inputs and `Some(source)` intact.
/// Arrange: `1_025` single-use inputs and a `SyntheticMemberError` on a `PreEffectFailure` member error.
/// Act: invoke `ConsumptionStageError::try_from_member_source`.
/// Assert: returns `SingleUseInputCountExceedsMaximum { actual_count: 1025, max_count: 1024 }`, exact downcasted `SyntheticMemberError`, and all `1_025` inputs.
#[test]
fn try_from_member_source_refuses_single_use_count_above_maximum_and_returns_source_and_inputs() {
    // Arrange
    let max_count = usize::try_from(MAX_DECRYPT_PIECE_RANGE_COUNT)
        .expect("MAX_DECRYPT_PIECE_RANGE_COUNT fits in usize");
    let oversized_count = max_count + 1;
    let expected_source = SyntheticMemberError {
        code: 204_u16,
        label: "oversized-batch",
    };
    let inputs: Vec<ConsumptionDecryptSingleUseInputs> = (0..oversized_count)
        .map(|_| {
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                build_memory_only_single_use_decrypt_secret(
                    MemoryOnlySingleUseDecryptSecretParamsOverrides::default(),
                ),
            )
        })
        .collect();
    let params = build_consumption_stage_member_error_params(
        Box::new(expected_source.clone()),
        ConsumptionStageMemberErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(inputs),
            ..Default::default()
        },
    );

    // Act
    let build_err = ConsumptionStageError::try_from_member_source(params)
        .expect_err("1025 single-use inputs exceed MAX_DECRYPT_PIECE_RANGE_COUNT");
    let parts = build_err.into_parts();

    // Assert
    assert_eq!(
        parts.reason,
        ConsumptionStageErrorValidationError::SingleUseInputCountExceedsMaximum {
            actual_count: oversized_count,
            max_count,
        }
    );
    assert_eq!(parts.unconsumed_single_use_inputs.len(), oversized_count);
    let returned = parts
        .returned_source
        .expect("opaque member source is preserved");
    assert_eq!(
        returned.downcast_ref::<SyntheticMemberError>(),
        Some(&expected_source)
    );
} // try_from_member_source_refuses_single_use_count_above_maximum_and_returns_source_and_inputs

/// Covers: XA-04, CR-07, BRANCH-ERROR-FROM-MEMBER-SOURCE-VALID
/// Contract: `try_from_member_source` wraps the opaque member source unchanged alongside outer metadata and valid moved single-use inputs.
/// Arrange: a `SyntheticMemberError` and one tagged single-use input under `PreEffectFailure`, plus a `SettledPostEffectFailure` member error with empty single-use inputs.
/// Act: build both errors via `build_consumption_stage_member_error`.
/// Assert: outer fields match, opaque source downcasts to exact `SyntheticMemberError`, and extracted single-use input matches by constant-time equality.
#[test]
fn try_from_member_source_admits_valid_member_errors_and_preserves_source_and_single_use() {
    // Arrange
    let secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let pre_source = SyntheticMemberError {
        code: 301_u16,
        label: "decrypt-pre-effect",
    };
    let settled_source = SyntheticMemberError {
        code: 302_u16,
        label: "settled-member",
    };
    let input = ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
        build_memory_only_single_use_decrypt_secret(
            MemoryOnlySingleUseDecryptSecretParamsOverrides {
                wrapper: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(single_use_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(vec![0x77_u8; 32]),
                            },
                        ))),
                    },
                )),
            },
        ),
    );
    let expected_input = ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
        build_memory_only_single_use_decrypt_secret(
            MemoryOnlySingleUseDecryptSecretParamsOverrides {
                wrapper: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(single_use_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(vec![0x77_u8; 32]),
                            },
                        ))),
                    },
                )),
            },
        ),
    );

    // Act
    let pre_error = build_consumption_stage_member_error(
        Box::new(pre_source.clone()),
        ConsumptionStageMemberErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(vec![input]),
            ..Default::default()
        },
    );
    let settled_error = build_consumption_stage_member_error(
        Box::new(settled_source.clone()),
        ConsumptionStageMemberErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::SettledPostEffectFailure),
            unconsumed_single_use_inputs: Some(Vec::new()),
            ..Default::default()
        },
    );

    // Assert
    assert_eq!(
        pre_error.disposition(),
        ConsumptionStageDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_error.operation(),
        ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup
    );
    assert_eq!(
        pre_error.failed_capability(),
        ConsumptionFailedCapability::StreamingDecryption
    );
    assert_eq!(
        pre_error.recovery_action(),
        ConsumptionRecoveryAction::InspectMemberDiagnosticsAndEscalate
    );
    assert_eq!(
        pre_error.downcast_member_source::<SyntheticMemberError>(),
        Some(&pre_source)
    );
    assert_eq!(pre_error.unconsumed_single_use_input_count(), 1);
    let recovered = pre_error.into_unconsumed_single_use_inputs();
    assert_eq!(recovered, vec![expected_input]);
    assert_eq!(
        settled_error.disposition(),
        ConsumptionStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        settled_error.operation(),
        ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup
    );
    assert_eq!(
        settled_error.failed_capability(),
        ConsumptionFailedCapability::StreamingDecryption
    );
    assert_eq!(
        settled_error.recovery_action(),
        ConsumptionRecoveryAction::InspectMemberDiagnosticsAndEscalate
    );
    assert_eq!(
        settled_error.downcast_member_source::<SyntheticMemberError>(),
        Some(&settled_source)
    );
    assert_eq!(settled_error.unconsumed_single_use_input_count(), 0);
} // try_from_member_source_admits_valid_member_errors_and_preserves_source_and_single_use
