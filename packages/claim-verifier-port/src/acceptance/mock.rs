//! Reusable `test-support` owned-object `<Type>Overrides` structs, valid-default `build_*` builders, and standalone function mock for [`super`].

use std::collections::BTreeSet;

use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    ClaimVerifierInputFormDescriptor, ClaimVerifierMemberDeclaration,
    ClaimVerifierMemberDeclarationConstructorParamsOverrides, ClaimVerifierOutputFormDescriptor,
    ClaimVerifierPlanParams, ClaimVerifierPlanParamsConstructorParamsOverrides,
    IssuedVoucherOutputFormOverrides, VerifierKeyStatus, VoucherRequestInputFormOverrides,
    build_claim_verifier_member_declaration, build_claim_verifier_plan_params,
    build_issued_voucher_output_form, build_voucher_request_input_form,
};

use super::interface::{
    ClaimVerifierAcceptanceDeps, ClaimVerifierAcceptanceParams, ClaimVerifierAcceptancePayload,
    ClaimVerifierAcceptanceReturn, ClaimVerifierKeyStatusExpectation,
};

/// Fieldless overrides struct for [`build_claim_verifier_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVerifierAcceptanceDepsOverrides {}

/// Builds a valid fieldless [`ClaimVerifierAcceptanceDeps`].
#[must_use]
pub const fn build_claim_verifier_acceptance_deps(
    overrides: ClaimVerifierAcceptanceDepsOverrides,
) -> ClaimVerifierAcceptanceDeps {
    let ClaimVerifierAcceptanceDepsOverrides {} = overrides;
    ClaimVerifierAcceptanceDeps {}
}

/// Optional field overrides for [`build_claim_verifier_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVerifierAcceptanceParamsOverrides {
    /// Optional replacement [`ClaimVerifierMemberDeclaration`].
    pub declaration: Option<ClaimVerifierMemberDeclaration>,
    /// Optional replacement [`ClaimVerifierPlanParams`].
    pub plan_params: Option<ClaimVerifierPlanParams>,
    /// Optional replacement closed set of bound [`SignatureSchemeId`] collaborators (`None` aligns with `declaration.required_signature_schemes()`).
    pub bound_signature_schemes: Option<BTreeSet<SignatureSchemeId>>,
}

/// Builds a valid [`ClaimVerifierAcceptanceParams`] composing [`build_claim_verifier_member_declaration`] and [`build_claim_verifier_plan_params`].
#[must_use]
pub fn build_claim_verifier_acceptance_params(
    overrides: ClaimVerifierAcceptanceParamsOverrides,
) -> ClaimVerifierAcceptanceParams {
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_claim_verifier_member_declaration(
            ClaimVerifierMemberDeclarationConstructorParamsOverrides::default(),
        )
    });
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_claim_verifier_plan_params(
            ClaimVerifierPlanParamsConstructorParamsOverrides::default(),
        )
    });
    let bound_signature_schemes = overrides
        .bound_signature_schemes
        .unwrap_or_else(|| declaration.required_signature_schemes().clone());
    ClaimVerifierAcceptanceParams {
        declaration,
        plan_params,
        bound_signature_schemes,
    }
}

/// Optional field overrides for [`build_claim_verifier_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVerifierAcceptancePayloadOverrides {
    /// Optional replacement [`ClaimVerifierInputFormDescriptor`] (`None` defaults to `BaseDualSigned` `VoucherRequest`).
    pub input_form: Option<ClaimVerifierInputFormDescriptor>,
    /// Optional replacement [`ClaimVerifierKeyStatusExpectation`] (`None` defaults to `BaseDualSigned` with `Active` PQ and classical keys).
    pub key_status_expectation: Option<ClaimVerifierKeyStatusExpectation>,
}

/// Builds a valid [`ClaimVerifierAcceptancePayload`] aligned by default with [`build_claim_verifier_acceptance_params`].
#[must_use]
pub fn build_claim_verifier_acceptance_payload(
    overrides: ClaimVerifierAcceptancePayloadOverrides,
) -> ClaimVerifierAcceptancePayload {
    ClaimVerifierAcceptancePayload {
        input_form: overrides.input_form.unwrap_or_else(|| {
            ClaimVerifierInputFormDescriptor::VoucherRequest(build_voucher_request_input_form(
                VoucherRequestInputFormOverrides::default(),
            ))
        }),
        key_status_expectation: overrides.key_status_expectation.unwrap_or(
            ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                pq_key_status: VerifierKeyStatus::Active,
                classical_key_status: VerifierKeyStatus::Active,
            },
        ),
    }
}

/// Standalone function mock matching [`super::ClaimVerifierAcceptanceFn`] with zero extra parameters, returning built default [`ClaimVerifierOutputFormDescriptor::IssuedVoucher`].
pub fn mock_admit_claim_verifier_composition(
    _deps: &ClaimVerifierAcceptanceDeps,
    _params: ClaimVerifierAcceptanceParams,
    _payload: ClaimVerifierAcceptancePayload,
) -> ClaimVerifierAcceptanceReturn {
    Ok(ClaimVerifierOutputFormDescriptor::IssuedVoucher(
        build_issued_voucher_output_form(IssuedVoucherOutputFormOverrides::default()),
    ))
}
