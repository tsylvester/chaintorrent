//! Static trait-bound and function-mock conformance tests for [`super`].

use crate::declaration::{
    IdentityStageMemberDeclarationConstructorParamsOverrides,
    IdentityStageOutputFormBundleConstructorParamsOverrides,
    IdentityStagePlanParametersConstructorParamsOverrides, build_identity_stage_member_declaration,
    build_identity_stage_output_form_bundle, build_identity_stage_plan_parameters,
};

use super::interface::{
    AdmitIdentityStageCompositionFn, IdentityStageAcceptanceParams, IdentityStageCompositionRefusal,
};
use super::mock::{
    IdentityStageAcceptanceParamsOverrides, build_identity_stage_acceptance_params,
    mock_admit_identity_stage_composition,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IC-05
/// Contract: IdentityStageCompositionRefusal is Send + Sync + 'static, AdmitIdentityStageCompositionFn binds both production and mock acceptance functions, and mock returns the default output bundle while production admits aligned default inputs.
/// Arrange: default member declaration, default BindIdentity plan parameters, and acceptance params built via build_identity_stage_acceptance_params.
/// Act: assert Send + Sync + 'static bounds, bind mock and production functions to AdmitIdentityStageCompositionFn, and invoke both on params.
/// Assert: static bounds hold, mock returns Ok(build_identity_stage_output_form_bundle(Default::default())), and production returns Ok.
#[test]
fn acceptance_surface_satisfies_thread_safety_and_mock_signature_contract() {
    // Arrange
    assert_send_sync_static::<IdentityStageCompositionRefusal>();
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides::default(),
    );
    let params: IdentityStageAcceptanceParams<'_> = build_identity_stage_acceptance_params(
        &decl,
        &plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    );
    let mock_fn: AdmitIdentityStageCompositionFn = mock_admit_identity_stage_composition;
    let prod_fn: AdmitIdentityStageCompositionFn = super::admit_identity_stage_composition;

    // Act
    let mock_result = mock_fn(params);
    let prod_result = prod_fn(params);

    // Assert
    assert_eq!(
        mock_result,
        Ok(build_identity_stage_output_form_bundle(
            IdentityStageOutputFormBundleConstructorParamsOverrides::default(),
        ))
    );
    assert!(prod_result.is_ok());
} // acceptance_surface_satisfies_thread_safety_and_mock_signature_contract
