//! Core unit tests for [`super`] verifying standalone acceptance function-pointer signature, thread-safety bounds, default `test-support` builders, and standalone function mock.

use std::error::Error;

use crate::declaration::{
    PairingStageOutputForms, PreparedBootstrapOutputFormsOverrides,
    build_prepared_bootstrap_output_forms,
};

use super::{
    PairingStageAcceptanceDeps, PairingStageAcceptanceDepsOverrides, PairingStageAcceptanceFn,
    PairingStageAcceptanceParams, PairingStageAcceptanceParamsOverrides,
    PairingStageAcceptancePayload, PairingStageAcceptancePayloadOverrides,
    PairingStageCompositionRefusal, admit_pairing_stage_composition,
    build_pairing_stage_acceptance_deps, build_pairing_stage_acceptance_params,
    build_pairing_stage_acceptance_payload, mock_admit_pairing_stage_composition,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

const fn assert_error_bounds<T: Error + Send + Sync + 'static>() {}

/// Covers: IC-05, IW-05, XA-02, X33, BRANCH-ACCEPT-COMPUTED-OUTPUT-FORMS
/// Contract: default test-support acceptance builders and mock_admit_pairing_stage_composition satisfy PairingStageAcceptanceFn, admit an aligned default invocation to PreparedBootstrap with 3 inheritance edges, and all acceptance surface types satisfy Send + Sync + 'static.
/// Arrange: default PairingStageAcceptanceDeps, PairingStageAcceptanceParams, PairingStageAcceptancePayload, and independent PreparedBootstrapOutputForms from build_* builders, with admit_pairing_stage_composition and mock_admit_pairing_stage_composition coerced to PairingStageAcceptanceFn.
/// Act: invoke admit_pairing_stage_composition and mock_admit_pairing_stage_composition through PairingStageAcceptanceFn pointers and check Send + Sync + 'static compile-time bounds.
/// Assert: both calls return Ok(expected_outputs) matching PreparedBootstrap with 3 inheritance edges.
#[test]
fn default_builders_admit_through_acceptance_fn_pointer_with_thread_safe_types() {
    // Arrange
    assert_send_sync_static::<PairingStageAcceptanceDeps>();
    assert_send_sync_static::<PairingStageAcceptanceParams>();
    assert_send_sync_static::<PairingStageAcceptancePayload>();
    assert_error_bounds::<PairingStageCompositionRefusal>();

    let deps = build_pairing_stage_acceptance_deps(PairingStageAcceptanceDepsOverrides);
    let params =
        build_pairing_stage_acceptance_params(PairingStageAcceptanceParamsOverrides::default());
    let payload =
        build_pairing_stage_acceptance_payload(PairingStageAcceptancePayloadOverrides::default());
    let expected_outputs = PairingStageOutputForms::PreparedBootstrap(
        build_prepared_bootstrap_output_forms(PreparedBootstrapOutputFormsOverrides::default()),
    );
    let acceptance_fn: PairingStageAcceptanceFn = admit_pairing_stage_composition;
    let mock_fn: PairingStageAcceptanceFn = mock_admit_pairing_stage_composition;

    // Act
    let actual = acceptance_fn(&deps, params.clone(), payload.clone());
    let mock_actual = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(actual, Ok(expected_outputs.clone()));
    assert_eq!(mock_actual, Ok(expected_outputs));
    assert!(matches!(
        actual,
        Ok(PairingStageOutputForms::PreparedBootstrap(ref prepared)) if prepared.inheritance.len() == 3
    ));
} // default_builders_admit_through_acceptance_fn_pointer_with_thread_safe_types
