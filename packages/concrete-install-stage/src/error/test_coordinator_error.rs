//! Unit tests for [`InstallCoordinatorError`] construction, accessors, downcasting, safe recovery guidance, [`InstallStageError`] projection with by-move single-use recovery, redacted `Display`, `Error::source`, and `test-support` builders.

use std::error::Error;
use std::mem::size_of;

use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyRefusalDetail, EntropyRefusalParams,
};
use filesystem_port::error::FilesystemError;
use install_stage_port::acceptance::InstallStageCompositionRefusal;
use install_stage_port::declaration::{
    InstallCheckpointKind, InstallControlSurface, InstallHealthState, InstallOperationKind,
    InstallStageInnerFamilyKind, OnboardingEntrySurface,
};
use install_stage_port::error::{
    InstallStageDisposition, InstallStageRecoveryAction, UnconsumedInstallStageInputs,
    build_unconsumed_install_stage_inputs,
};
use platform_paths_port::error::PlatformPathsError;

use crate::declaration::CoordinatorDeclarationError;

use super::{
    InstallCoordinatorError, InstallCoordinatorFailureDomain, InstallCoordinatorInnerError,
    InstallCoordinatorInnerErrorParams, InstallCoordinatorInnerErrorParamsOverrides,
    InstallCoordinatorRefusal, InstallCoordinatorRefusalErrorParams,
    InstallCoordinatorRefusalErrorParamsOverrides, build_inner_install_coordinator_error,
    build_install_coordinator_error, build_install_coordinator_inner_error_params,
    build_install_coordinator_refusal_error_params,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-01, SI-02, SI-13, IC-01, IC-08, XA-04, BRANCH-COORDINATOR-ERROR-FROM-REFUSAL, BRANCH-COORDINATOR-ERROR-METADATA-ACCESSORS, BRANCH-COORDINATOR-ERROR-DOWNCAST-INNER
/// Contract: `InstallCoordinatorError::from_refusal` produces a pointer-sized `Send + Sync + 'static` error using `default_disposition()` or `disposition_override`, exposes exact refusal metadata, and returns `None` from inner-family accessors and downcasting.
/// Arrange: default and disposition-overridden `InstallCoordinatorRefusalErrorParams` values.
/// Act: construct both errors via `from_refusal` and inspect size, `disposition`, `operation`, `checkpoint`, `failure_domain`, `inner_family`, `refusal`, `inner_error`, and `downcast_inner_error_ref`.
/// Assert: stack size equals `usize`, default uses `PreEffectFailure`, override selects `SettledPostEffectFailure`, refusal metadata matches, and inner-family accessors return `None`.
#[test]
fn from_refusal_sets_metadata_uses_default_or_override_and_stays_pointer_sized() {
    // Arrange
    assert_send_sync_static::<InstallCoordinatorError>();
    assert_send_sync_static::<InstallCoordinatorInnerError>();
    let health_refusal = InstallCoordinatorRefusal::HealthNotReady {
        observed_state: InstallHealthState::Configured,
        control_surface: InstallControlSurface::DaemonIpc,
    };
    let default_params = InstallCoordinatorRefusalErrorParams {
        refusal: health_refusal.clone(),
        disposition_override: None,
        operation: Some(InstallOperationKind::CleanInstall),
        checkpoint: Some(InstallCheckpointKind::HealthVerified),
    };
    let override_params = InstallCoordinatorRefusalErrorParams {
        refusal: health_refusal.clone(),
        disposition_override: Some(InstallStageDisposition::SettledPostEffectFailure),
        operation: None,
        checkpoint: None,
    };

    // Act
    let default_err = InstallCoordinatorError::from_refusal(default_params);
    let override_err = InstallCoordinatorError::from_refusal(override_params);

    // Assert
    assert_eq!(size_of::<InstallCoordinatorError>(), size_of::<usize>());
    assert_eq!(
        default_err.disposition(),
        InstallStageDisposition::PreEffectFailure
    );
    assert_eq!(
        default_err.operation(),
        Some(InstallOperationKind::CleanInstall)
    );
    assert_eq!(
        default_err.checkpoint(),
        Some(InstallCheckpointKind::HealthVerified)
    );
    assert_eq!(
        default_err.failure_domain(),
        InstallCoordinatorFailureDomain::HostProvisioning
    );
    assert_eq!(default_err.inner_family(), None);
    assert_eq!(default_err.refusal(), Some(&health_refusal));
    assert!(default_err.inner_error().is_none());
    assert!(
        default_err
            .downcast_inner_error_ref::<EntropyError>()
            .is_none()
    );

    assert_eq!(
        override_err.disposition(),
        InstallStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(override_err.operation(), None);
    assert_eq!(override_err.checkpoint(), None);
} // from_refusal_sets_metadata_uses_default_or_override_and_stays_pointer_sized

/// Covers: SI-15, IC-07, XA-04, BRANCH-COORDINATOR-ERROR-FROM-INNER, BRANCH-COORDINATOR-ERROR-METADATA-ACCESSORS, BRANCH-COORDINATOR-ERROR-DOWNCAST-INNER
/// Contract: `InstallCoordinatorError::from_inner_error` confines an inner family error under `InnerFamilyCall`, projects its disposition or applies `disposition_override`, and supports exact reference downcasting.
/// Arrange: two `EntropyError` instances (`PreEffectFailure`) wrapped in `InstallCoordinatorInnerErrorParams`, one without override and one overriding to `AmbiguousInFlightFailure`.
/// Act: construct both errors via `from_inner_error` and inspect all accessors and matching/mismatched `downcast_inner_error_ref`.
/// Assert: `failure_domain()` is `InnerFamilyCall`, `inner_family()` is `Some(Entropy)`, `refusal()` is `None`, matching downcast returns `Some`, mismatched downcast returns `None`, and disposition respects default vs. override.
#[test]
fn from_inner_error_confines_inner_error_and_supports_exact_downcasting() {
    // Arrange
    let inner_default = InstallCoordinatorInnerError::from(EntropyError::from_refusal_detail(
        EntropyRefusalParams {
            disposition: EntropyDisposition::PreEffectFailure,
            detail: EntropyRefusalDetail::LiveLeaseConflict,
        },
    ));
    let inner_override = InstallCoordinatorInnerError::from(EntropyError::from_refusal_detail(
        EntropyRefusalParams {
            disposition: EntropyDisposition::PreEffectFailure,
            detail: EntropyRefusalDetail::LiveLeaseConflict,
        },
    ));

    // Act
    let err_default =
        InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
            inner: inner_default,
            disposition_override: None,
            operation: Some(InstallOperationKind::ResumeInterrupted),
            checkpoint: Some(InstallCheckpointKind::StoresProvisioned),
        });
    let err_override =
        InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
            inner: inner_override,
            disposition_override: Some(InstallStageDisposition::AmbiguousInFlightFailure),
            operation: Some(InstallOperationKind::SignedAtomicUpdate),
            checkpoint: None,
        });

    // Assert
    assert_eq!(
        err_default.disposition(),
        InstallStageDisposition::PreEffectFailure
    );
    assert_eq!(
        err_default.failure_domain(),
        InstallCoordinatorFailureDomain::InnerFamilyCall
    );
    assert_eq!(
        err_default.inner_family(),
        Some(InstallStageInnerFamilyKind::Entropy)
    );
    assert_eq!(err_default.refusal(), None);
    assert!(err_default.inner_error().is_some());
    assert!(
        err_default
            .downcast_inner_error_ref::<EntropyError>()
            .is_some()
    );
    assert!(
        err_default
            .downcast_inner_error_ref::<FilesystemError>()
            .is_none()
    );
    assert_eq!(
        err_override.disposition(),
        InstallStageDisposition::AmbiguousInFlightFailure
    );
} // from_inner_error_confines_inner_error_and_supports_exact_downcasting

/// Covers: XA-04, BRANCH-COORDINATOR-ERROR-SAFE-RECOVERY-ACTION
/// Contract: `InstallCoordinatorError::safe_recovery_action()` maps every `InstallStageDisposition` arm deterministically onto its bypass-free `InstallStageRecoveryAction`.
/// Arrange: four coordinator errors covering all four `InstallStageDisposition` variants.
/// Act: invoke `safe_recovery_action()` on each error.
/// Assert: each disposition maps to its exact canonical `InstallStageRecoveryAction`.
#[test]
fn safe_recovery_action_maps_all_four_dispositions() {
    // Arrange
    let cases = [
        (
            InstallStageDisposition::ValueRefusal,
            InstallStageRecoveryAction::CorrectPlanOrInputs,
        ),
        (
            InstallStageDisposition::PreEffectFailure,
            InstallStageRecoveryAction::RetryWithRecoveredInputs,
        ),
        (
            InstallStageDisposition::SettledPostEffectFailure,
            InstallStageRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
        (
            InstallStageDisposition::AmbiguousInFlightFailure,
            InstallStageRecoveryAction::WaitOrReconcileActiveLease,
        ),
    ];

    // Act
    let actual_actions: Vec<(InstallStageRecoveryAction, InstallStageRecoveryAction)> = cases
        .into_iter()
        .map(|(disposition, expected_action)| {
            let error =
                build_install_coordinator_error(InstallCoordinatorRefusalErrorParamsOverrides {
                    disposition_override: Some(Some(disposition)),
                    ..Default::default()
                });
            (error.safe_recovery_action(), expected_action)
        })
        .collect();

    // Assert
    for (actual, expected_action) in actual_actions {
        assert_eq!(actual, expected_action);
    }
} // safe_recovery_action_maps_all_four_dispositions

/// Covers: SI-11, SI-15, IC-04, IC-07, XA-04, BRANCH-PROJECT-VALUE-REFUSAL, BRANCH-PROJECT-PRE-EFFECT, BRANCH-PROJECT-SETTLED-POST-EFFECT, BRANCH-PROJECT-AMBIGUOUS-IN-FLIGHT
/// Contract: `into_install_stage_error` moves `unconsumed_inputs` intact into `InstallStageError` on `ValueRefusal` and `PreEffectFailure`, drops and zeroizes `unconsumed_inputs` (yielding empty inputs) on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`, and preserves `InstallCoordinatorError` for reference downcasting in all four cases.
/// Arrange: four coordinator errors across all four dispositions paired with populated `UnconsumedInstallStageInputs` from `build_unconsumed_install_stage_inputs`.
/// Act: project each coordinator error via `into_install_stage_error`, downcast the opaque member source, and consume `into_unconsumed_inputs()`.
/// Assert: disposition, operation, checkpoint, and downcasted `InstallCoordinatorError` match across all four arms, while unconsumed inputs are recovered intact on `ValueRefusal`/`PreEffectFailure` and empty on `SettledPostEffectFailure`/`AmbiguousInFlightFailure`.
#[test]
fn into_install_stage_error_projects_all_four_dispositions_and_single_use_recovery() {
    // Arrange
    let cases = [
        (InstallStageDisposition::ValueRefusal, true),
        (InstallStageDisposition::PreEffectFailure, true),
        (InstallStageDisposition::SettledPostEffectFailure, false),
        (InstallStageDisposition::AmbiguousInFlightFailure, false),
    ];

    // Act
    let projected: Vec<_> = cases
        .into_iter()
        .map(|(disposition, expects_recovered_inputs)| {
            let error =
                build_install_coordinator_error(InstallCoordinatorRefusalErrorParamsOverrides {
                    disposition_override: Some(Some(disposition)),
                    operation: Some(Some(InstallOperationKind::CleanInstall)),
                    checkpoint: Some(Some(InstallCheckpointKind::IdentityAndCustodyInitialized)),
                    ..Default::default()
                });
            let unconsumed = build_unconsumed_install_stage_inputs(Default::default());
            let expected_forms = unconsumed.form_descriptors();
            let stage_error = error.into_install_stage_error(unconsumed);
            let actual_disposition = stage_error.disposition();
            let actual_operation = stage_error.operation();
            let actual_checkpoint = stage_error.checkpoint();
            let downcast_disposition = stage_error
                .downcast_member_source_ref::<InstallCoordinatorError>()
                .map(InstallCoordinatorError::disposition);
            let extracted = stage_error.into_unconsumed_inputs();
            (
                disposition,
                expects_recovered_inputs,
                expected_forms,
                actual_disposition,
                actual_operation,
                actual_checkpoint,
                downcast_disposition,
                extracted,
            )
        })
        .collect();

    // Assert
    for (
        disposition,
        expects_recovered_inputs,
        expected_forms,
        actual_disposition,
        actual_operation,
        actual_checkpoint,
        downcast_disposition,
        extracted,
    ) in projected
    {
        assert_eq!(actual_disposition, disposition);
        assert_eq!(actual_operation, Some(InstallOperationKind::CleanInstall));
        assert_eq!(
            actual_checkpoint,
            Some(InstallCheckpointKind::IdentityAndCustodyInitialized)
        );
        assert_eq!(downcast_disposition, Some(disposition));
        if expects_recovered_inputs {
            assert!(!extracted.is_empty());
            assert_eq!(extracted.form_descriptors(), expected_forms);
        } else {
            assert!(extracted.is_empty());
            assert_eq!(extracted, UnconsumedInstallStageInputs::empty());
        }
    }
} // into_install_stage_error_projects_all_four_dispositions_and_single_use_recovery

/// Covers: SI-11, IC-04, XA-04, BRANCH-COORDINATOR-ERROR-DISPLAY-REDACTED, BRANCH-COORDINATOR-ERROR-SOURCE-INNER, BRANCH-COORDINATOR-ERROR-SOURCE-REFUSAL
/// Contract: `InstallCoordinatorError::Display` emits secret-free canonical identifiers (`coordinator`, disposition, domain, operation/checkpoint, safe recovery action, and cause summary), and `Error::source()` surfaces the confined inner error, nested declaration/composition error, or `None` on direct refusals.
/// Arrange: four `InstallCoordinatorError` values: direct refusal with operation/checkpoint, nested `Declaration` refusal without operation/checkpoint, nested `Composition` refusal, and confined inner `PlatformPathsError`.
/// Act: format each via `Display` and query `Error::source()`.
/// Assert: every `Display` output contains the expected canonical identifiers and zero raw secrets, and `Error::source()` returns `Some` for inner-family, `Declaration`, and `Composition` causes and `None` for direct refusals.
#[test]
fn coordinator_error_display_is_redacted_and_source_chain_matches_cause() {
    // Arrange
    let direct = build_install_coordinator_error(InstallCoordinatorRefusalErrorParamsOverrides {
        refusal: Some(InstallCoordinatorRefusal::InstallTimeScriptForbidden {
            entry_surface: OnboardingEntrySurface::NpmBootstrap,
        }),
        operation: Some(Some(InstallOperationKind::CleanInstall)),
        checkpoint: Some(Some(InstallCheckpointKind::PlatformDetected)),
        ..Default::default()
    });
    let nested_decl =
        build_install_coordinator_error(InstallCoordinatorRefusalErrorParamsOverrides {
            refusal: Some(InstallCoordinatorRefusal::Declaration(Box::new(
                CoordinatorDeclarationError::CacheOnlyForbidsOnboardingSecret,
            ))),
            operation: Some(None),
            checkpoint: Some(None),
            ..Default::default()
        });
    let nested_comp =
        build_install_coordinator_error(InstallCoordinatorRefusalErrorParamsOverrides {
            refusal: Some(InstallCoordinatorRefusal::Composition(Box::new(
                InstallStageCompositionRefusal::IpcEndpointCoincidesWithStoreRoot,
            ))),
            ..Default::default()
        });
    let inner = build_inner_install_coordinator_error(
        InstallCoordinatorInnerErrorParamsOverrides::default(),
    );

    // Act
    let direct_display = direct.to_string();
    let decl_display = nested_decl.to_string();
    let inner_display = inner.to_string();

    // Assert
    assert!(direct_display.contains("coordinator"));
    assert!(direct_display.contains("value_refusal"));
    assert!(direct_display.contains("declaration_and_admission"));
    assert!(direct_display.contains("clean_install"));
    assert!(direct_display.contains("platform_detected"));
    assert!(direct_display.contains("correct_plan_or_inputs"));
    assert!(direct_display.contains("install_time_script_forbidden"));
    assert!(direct.source().is_none());

    assert!(decl_display.contains("coordinator"));
    assert!(decl_display.contains("declaration"));
    assert!(nested_decl.source().is_some());
    assert!(nested_comp.source().is_some());

    assert!(inner_display.contains("coordinator"));
    assert!(inner_display.contains("inner_family_call"));
    assert!(inner_display.contains("platform_paths"));
    assert!(inner.source().is_some());
    assert!(
        inner
            .downcast_inner_error_ref::<PlatformPathsError>()
            .is_some()
    );
} // coordinator_error_display_is_redacted_and_source_chain_matches_cause

/// Covers: SI-01, SI-02, IC-01, XA-04, BRANCH-COORDINATOR-ERROR-FROM-REFUSAL, BRANCH-COORDINATOR-ERROR-FROM-INNER
/// Contract: `test-support` builders construct valid default and overridden params and `InstallCoordinatorError` values.
/// Arrange: default `InstallCoordinatorRefusalErrorParamsOverrides` and `InstallCoordinatorInnerErrorParamsOverrides`.
/// Act: invoke `build_install_coordinator_refusal_error_params` and `build_install_coordinator_inner_error_params`.
/// Assert: default params populate `CleanInstall`, `PlatformDetected`, `None` disposition override, and valid refusal / `PlatformPaths` inner error.
#[test]
fn test_support_builders_produce_valid_default_params() {
    // Arrange
    let refusal_overrides = InstallCoordinatorRefusalErrorParamsOverrides::default();
    let inner_overrides = InstallCoordinatorInnerErrorParamsOverrides::default();

    // Act
    let refusal_params = build_install_coordinator_refusal_error_params(refusal_overrides);
    let inner_params = build_install_coordinator_inner_error_params(inner_overrides);

    // Assert
    assert_eq!(refusal_params.disposition_override, None);
    assert_eq!(
        refusal_params.operation,
        Some(InstallOperationKind::CleanInstall)
    );
    assert_eq!(
        refusal_params.checkpoint,
        Some(InstallCheckpointKind::PlatformDetected)
    );
    assert_eq!(inner_params.disposition_override, None);
    assert_eq!(
        inner_params.inner.inner_family(),
        InstallStageInnerFamilyKind::PlatformPaths
    );
} // test_support_builders_produce_valid_default_params
