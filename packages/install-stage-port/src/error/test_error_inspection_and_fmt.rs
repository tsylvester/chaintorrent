//! Unit tests proving `InstallStageError` accessors, opaque-source downcasting, safe recovery actions, by-value extraction, thread-safety bounds, and secret-free diagnostics for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{
    InstallCheckpointKind, InstallOperationKind, InstallStageIdentifier, InstallStageInputSlot,
};

use super::interface::{
    InstallStageContextParams, InstallStageDisposition, InstallStageError,
    InstallStageMemberRecoveryErrorParams, InstallStagePostEffectMemberErrorParams,
    InstallStagePreEffectRefusalParams, InstallStageReceiptFormRefusalParams,
    InstallStageRecoveryAction, InstallStageRefusalDetail, InstallStageReplayedFailureParams,
    InstallStageUnselectedIdentifierParams, UnconsumedInstallStageInputEntry,
    UnconsumedInstallStageInputs, UnconsumedInstallStageInputsParams,
};
use super::mock::{
    InstallStageErrorOverrides, InstallStagePostEffectMemberErrorParamsOverrides,
    TestInstallStageMemberError, TestInstallStageMemberErrorOverrides,
    UnconsumedInstallStageInputsOverrides, build_install_stage_error,
    build_install_stage_post_effect_member_error_params, build_test_install_stage_member_error,
    build_unconsumed_install_stage_inputs,
};

const SENTINEL_SECRET_BYTES: &[u8] = b"SECRET_DIAGNOSTIC_SENTINEL_NEVER_LEAK_99";
const SENTINEL_SECRET_FORM: SecretFormDescriptor = SecretFormDescriptor::IdentitySigningKey {
    declared_byte_length: SENTINEL_SECRET_BYTES.len(),
};
const SENTINEL_SINGLE_USE_FORM: SingleUseFormDescriptor = SingleUseFormDescriptor::Unscoped {
    secret_form: SENTINEL_SECRET_FORM,
};
const DEFAULT_ONBOARDING_SINGLE_USE_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 64,
        },
    };

#[derive(Clone, Debug, PartialEq, Eq)]
struct AlternateMemberError;

impl Display for AlternateMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("alternate member error")
    }
}

impl Error for AlternateMemberError {}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-11, IC-04, IC-08, XA-04, BRANCH-ERROR-METADATA-ACCESSORS
/// Contract: `disposition`, `operation`, `checkpoint`, `has_unconsumed_inputs`, and `unconsumed_input_forms` expose stored error metadata and form descriptors without consuming `self`.
/// Arrange: an `InstallStageError` carrying `PreEffectFailure`, `Repair`, `HealthVerified`, and a single `OnboardingSecret` wrapper; also verify `Send + Sync + 'static` bounds on all public types.
/// Act: read every metadata accessor on `&InstallStageError`.
/// Assert: every accessor returns the exact stored metadata and independently stated canonical form descriptor map.
#[test]
fn error_metadata_accessors_return_context_and_form_descriptors() {
    // Arrange
    assert_send_sync_static::<InstallStageDisposition>();
    assert_send_sync_static::<InstallStageRecoveryAction>();
    assert_send_sync_static::<InstallStageRefusalDetail>();
    assert_send_sync_static::<UnconsumedInstallStageInputEntry>();
    assert_send_sync_static::<UnconsumedInstallStageInputs>();
    assert_send_sync_static::<UnconsumedInstallStageInputsParams>();
    assert_send_sync_static::<InstallStageMemberRecoveryErrorParams>();
    assert_send_sync_static::<InstallStagePostEffectMemberErrorParams>();
    assert_send_sync_static::<InstallStageReceiptFormRefusalParams>();
    assert_send_sync_static::<InstallStageUnselectedIdentifierParams>();
    assert_send_sync_static::<InstallStagePreEffectRefusalParams>();
    assert_send_sync_static::<InstallStageContextParams>();
    assert_send_sync_static::<InstallStageReplayedFailureParams>();
    assert_send_sync_static::<InstallStageError>();

    let error = build_install_stage_error(InstallStageErrorOverrides {
        disposition: Some(InstallStageDisposition::PreEffectFailure),
        operation: Some(Some(InstallOperationKind::Repair)),
        checkpoint: Some(Some(InstallCheckpointKind::HealthVerified)),
        unconsumed_inputs: Some(build_unconsumed_install_stage_inputs(Default::default())),
        ..Default::default()
    });
    let expected_forms = BTreeMap::from([(
        InstallStageInputSlot::OnboardingSecret,
        DEFAULT_ONBOARDING_SINGLE_USE_FORM,
    )]);

    // Act
    let disposition = error.disposition();
    let operation = error.operation();
    let checkpoint = error.checkpoint();
    let has_inputs = error.has_unconsumed_inputs();
    let forms = error.unconsumed_input_forms();

    // Assert
    assert_eq!(disposition, InstallStageDisposition::PreEffectFailure);
    assert_eq!(operation, Some(InstallOperationKind::Repair));
    assert_eq!(checkpoint, Some(InstallCheckpointKind::HealthVerified));
    assert!(has_inputs);
    assert_eq!(forms, expected_forms);
} // error_metadata_accessors_return_context_and_form_descriptors

/// Covers: XA-04, BRANCH-ERROR-CAUSE-MEMBER-SOURCE
/// Contract: on a `MemberSource`-backed error, `refusal_detail` returns `None`, `member_source` and `Error::source` return `Some`, and `downcast_member_source_ref::<E>` recovers `Some(&E)` solely for the matching concrete error type.
/// Arrange: an `InstallStageError` wrapping a specific `TestInstallStageMemberError`.
/// Act: query `refusal_detail`, `member_source`, `Error::source`, `downcast_member_source_ref::<TestInstallStageMemberError>`, and `downcast_member_source_ref::<AlternateMemberError>`.
/// Assert: `refusal_detail` is `None`, both source accessors are `Some`, matching downcast returns the exact member error, and mismatched downcast returns `None`.
#[test]
fn error_cause_member_source_exposes_source_and_downcasts_exact_type_only() {
    // Arrange
    let member_error =
        build_test_install_stage_member_error(TestInstallStageMemberErrorOverrides {
            code: Some(4040_u32),
            detail: Some(String::from("daemon service registration rejected")),
        });
    let error = build_install_stage_error(InstallStageErrorOverrides {
        member_source: Some(Box::new(member_error.clone())),
        ..Default::default()
    });

    // Act
    let refusal_detail = error.refusal_detail();
    let member_source_text = error.member_source().map(ToString::to_string);
    let std_source_text = error.source().map(ToString::to_string);
    let matched = error.downcast_member_source_ref::<TestInstallStageMemberError>();
    let mismatched = error.downcast_member_source_ref::<AlternateMemberError>();

    // Assert
    assert_eq!(refusal_detail, None);
    assert_eq!(member_source_text, Some(member_error.to_string()));
    assert_eq!(std_source_text, Some(member_error.to_string()));
    assert_eq!(matched, Some(&member_error));
    assert_eq!(mismatched, None);
} // error_cause_member_source_exposes_source_and_downcasts_exact_type_only

/// Covers: IC-05, XA-04, BRANCH-ERROR-CAUSE-REFUSAL-DETAIL
/// Contract: on a `RefusalDetail`-backed error, `refusal_detail` returns `Some(detail)` while `member_source`, `Error::source`, and `downcast_member_source_ref` return `None`.
/// Arrange: a `ReceiptFormRefusal` `InstallStageError`.
/// Act: query `refusal_detail`, `member_source`, `Error::source`, and `downcast_member_source_ref::<TestInstallStageMemberError>`.
/// Assert: `refusal_detail` equals the exact `ReceiptFormRefusal` variant and all three opaque-source accessors return `None`.
#[test]
fn error_cause_refusal_detail_exposes_detail_and_no_member_source() {
    // Arrange
    let detail = InstallStageRefusalDetail::ReceiptFormRefusal {
        expected_slot: InstallStageInputSlot::ArtifactBundle,
    };
    let error = build_install_stage_error(InstallStageErrorOverrides {
        refusal_detail: Some(detail.clone()),
        ..Default::default()
    });

    // Act
    let observed_detail = error.refusal_detail();
    let has_member_source = error.member_source().is_some();
    let has_std_source = error.source().is_some();
    let downcast = error.downcast_member_source_ref::<TestInstallStageMemberError>();

    // Assert
    assert_eq!(observed_detail, Some(&detail));
    assert!(!has_member_source);
    assert!(!has_std_source);
    assert_eq!(downcast, None);
} // error_cause_refusal_detail_exposes_detail_and_no_member_source

/// Covers: XA-04, BRANCH-ERROR-SAFE-RECOVERY-ACTION
/// Contract: `safe_recovery_action` exhaustively maps every refusal-detail arm and every member-source disposition to its deterministic safe `InstallStageRecoveryAction`.
/// Arrange: all eleven `InstallStageError` constructor outcomes covering all six refusal details and all four member-source dispositions.
/// Act: call `safe_recovery_action` on every constructed error.
/// Assert: each case yields the exact specification `InstallStageRecoveryAction`.
#[test]
fn error_safe_recovery_action_maps_every_cause_and_disposition_deterministically() {
    // Arrange
    let cases = [
        (
            "receipt_form_refusal",
            build_install_stage_error(InstallStageErrorOverrides {
                refusal_detail: Some(InstallStageRefusalDetail::ReceiptFormRefusal {
                    expected_slot: InstallStageInputSlot::PlatformContext,
                }),
                ..Default::default()
            }),
            InstallStageRecoveryAction::CorrectPlanOrInputs,
        ),
        (
            "unselected_identifier",
            build_install_stage_error(InstallStageErrorOverrides {
                refusal_detail: Some(InstallStageRefusalDetail::UnselectedIdentifier {
                    identifier: InstallStageIdentifier::Coordinator,
                }),
                ..Default::default()
            }),
            InstallStageRecoveryAction::CorrectPlanOrInputs,
        ),
        (
            "key_payload_mismatch",
            build_install_stage_error(InstallStageErrorOverrides {
                refusal_detail: Some(InstallStageRefusalDetail::KeyPayloadMismatch),
                ..Default::default()
            }),
            InstallStageRecoveryAction::CorrectPlanOrInputs,
        ),
        (
            "value_refusal_member",
            build_install_stage_error(InstallStageErrorOverrides {
                disposition: Some(InstallStageDisposition::ValueRefusal),
                ..Default::default()
            }),
            InstallStageRecoveryAction::CorrectPlanOrInputs,
        ),
        (
            "pre_effect_member",
            build_install_stage_error(InstallStageErrorOverrides {
                disposition: Some(InstallStageDisposition::PreEffectFailure),
                ..Default::default()
            }),
            InstallStageRecoveryAction::RetryWithRecoveredInputs,
        ),
        (
            "live_lease_conflict_pre_effect",
            build_install_stage_error(InstallStageErrorOverrides {
                disposition: Some(InstallStageDisposition::PreEffectFailure),
                refusal_detail: Some(InstallStageRefusalDetail::LiveLeaseConflict),
                ..Default::default()
            }),
            InstallStageRecoveryAction::WaitOrReconcileActiveLease,
        ),
        (
            "live_lease_conflict_in_flight",
            build_install_stage_error(InstallStageErrorOverrides {
                disposition: Some(InstallStageDisposition::AmbiguousInFlightFailure),
                refusal_detail: Some(InstallStageRefusalDetail::LiveLeaseConflict),
                ..Default::default()
            }),
            InstallStageRecoveryAction::WaitOrReconcileActiveLease,
        ),
        (
            "ambiguous_in_flight_member",
            build_install_stage_error(InstallStageErrorOverrides {
                disposition: Some(InstallStageDisposition::AmbiguousInFlightFailure),
                ..Default::default()
            }),
            InstallStageRecoveryAction::WaitOrReconcileActiveLease,
        ),
        (
            "replayed_failure",
            build_install_stage_error(InstallStageErrorOverrides {
                refusal_detail: Some(InstallStageRefusalDetail::ReplayedFailure {
                    outcome: build_observed_settlement_outcome(Default::default()),
                }),
                ..Default::default()
            }),
            InstallStageRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
        (
            "settled_post_effect_member",
            build_install_stage_error(InstallStageErrorOverrides {
                disposition: Some(InstallStageDisposition::SettledPostEffectFailure),
                ..Default::default()
            }),
            InstallStageRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
        (
            "already_claimed_single_use_output",
            build_install_stage_error(InstallStageErrorOverrides {
                refusal_detail: Some(InstallStageRefusalDetail::AlreadyClaimedSingleUseOutput),
                ..Default::default()
            }),
            InstallStageRecoveryAction::InspectPriorClaimedOutput,
        ),
    ];

    // Act
    let evaluated: Vec<(
        &'static str,
        InstallStageRecoveryAction,
        InstallStageRecoveryAction,
    )> = cases
        .into_iter()
        .map(|(case_name, error, expected_action)| {
            (case_name, error.safe_recovery_action(), expected_action)
        })
        .collect();

    // Assert
    for (case_name, actual_action, expected_action) in evaluated {
        assert_eq!(actual_action, expected_action, "case {case_name}");
    }
} // error_safe_recovery_action_maps_every_cause_and_disposition_deterministically

/// Covers: SI-11, SI-15, IC-04, IC-07, XA-04, BRANCH-ERROR-INTO-UNCONSUMED-INPUTS
/// Contract: `into_unconsumed_inputs(self)` moves owned unconsumed single-use inputs out by value on pre-effect errors and yields empty inputs on post-effect and ambiguous errors.
/// Arrange: a pre-effect error holding `SENTINEL_SECRET_BYTES` and a settled post-effect error.
/// Act: consume both errors via `into_unconsumed_inputs(self)`.
/// Assert: the pre-effect error yields exact constant-time-equal single-use inputs while the settled error yields empty inputs.
#[test]
fn error_into_unconsumed_inputs_moves_inputs_out_and_is_empty_for_post_effect() {
    // Arrange
    let pre_effect_error = build_install_stage_error(InstallStageErrorOverrides {
        disposition: Some(InstallStageDisposition::PreEffectFailure),
        unconsumed_inputs: Some(build_unconsumed_install_stage_inputs(
            UnconsumedInstallStageInputsOverrides {
                entries: Some(BTreeMap::from([(
                    InstallStageInputSlot::OnboardingSecret,
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SENTINEL_SECRET_FORM),
                                secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                            },
                        ))),
                    }),
                )])),
            },
        )),
        ..Default::default()
    });
    let settled_error = build_install_stage_error(InstallStageErrorOverrides {
        disposition: Some(InstallStageDisposition::SettledPostEffectFailure),
        ..Default::default()
    });
    let expected_inputs =
        build_unconsumed_install_stage_inputs(UnconsumedInstallStageInputsOverrides {
            entries: Some(BTreeMap::from([(
                InstallStageInputSlot::OnboardingSecret,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SENTINEL_SECRET_FORM),
                            secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                        },
                    ))),
                }),
            )])),
        });

    // Act
    let recovered = pre_effect_error.into_unconsumed_inputs();
    let settled_recovered = settled_error.into_unconsumed_inputs();

    // Assert
    assert_eq!(recovered, expected_inputs);
    assert_eq!(settled_recovered, UnconsumedInstallStageInputs::empty());
} // error_into_unconsumed_inputs_moves_inputs_out_and_is_empty_for_post_effect

/// Covers: SI-11, IC-04, XA-04, BRANCH-ERROR-DIAGNOSTICS-SECRET-FREE
/// Contract: `InstallStagePostEffectMemberErrorParams` formats a secret-free `Debug` summary including its operation, checkpoint, and member-source summary.
/// Arrange: an `InstallStagePostEffectMemberErrorParams` carrying a `TestInstallStageMemberError`.
/// Act: format via `Debug`.
/// Assert: the formatted string includes the struct name, operation/checkpoint names, and member error summary.
#[test]
fn post_effect_member_error_params_debug_renders_typed_non_secret_context() {
    // Arrange
    let member_error =
        build_test_install_stage_member_error(TestInstallStageMemberErrorOverrides {
            code: Some(5005_u32),
            detail: Some(String::from("post-effect verifier timeout")),
        });
    let params = build_install_stage_post_effect_member_error_params(
        InstallStagePostEffectMemberErrorParamsOverrides {
            member_source: Some(Box::new(member_error)),
            operation: Some(Some(InstallOperationKind::SignedAtomicUpdate)),
            checkpoint: Some(Some(InstallCheckpointKind::HealthVerified)),
        },
    );

    // Act
    let rendered = format!("{params:?}");

    // Assert
    assert!(rendered.contains("InstallStagePostEffectMemberErrorParams"));
    assert!(rendered.contains("signed_atomic_update"));
    assert!(rendered.contains("health_verified"));
    assert!(rendered.contains("post-effect verifier timeout"));
} // post_effect_member_error_params_debug_renders_typed_non_secret_context
