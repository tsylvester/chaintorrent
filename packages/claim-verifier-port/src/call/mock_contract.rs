//! Reusable `test-support` `<Type>Overrides`, `build_*` builders, and exact-signature function mocks for producer-contract and consumer-contract runners.

use std::collections::BTreeSet;
use std::future::ready;

use protocol_products::key_commitment::SignatureSchemeId;

use crate::acceptance::ClaimVerifierKeyStatusExpectation;
use crate::declaration::{
    ClaimVerifierInputFormDescriptor, ClaimVerifierMemberDeclaration,
    ClaimVerifierMemberDeclarationConstructorParamsOverrides, ClaimVerifierOperationKind,
    ClaimVerifierPayload, ClaimVerifierPayloadBody, ClaimVerifierPayloadOverrides,
    ClaimVerifierPlanParams, ClaimVerifierPlanParamsConstructorParamsOverrides,
    ClaimVoucherVerificationInputConstructorParamsOverrides, VerifierKeyQueryInputFormOverrides,
    VerifierKeyStatus, build_claim_verifier_member_declaration, build_claim_verifier_payload,
    build_claim_verifier_plan_params, build_claim_voucher_verification_input,
    build_verifier_key_query_input_form,
};

use super::interface::ClaimVerifierCallDeps;
use super::interface_contract::{
    ClaimVerifierConsumerContractDeps, ClaimVerifierConsumerContractFn,
    ClaimVerifierConsumerContractFuture, ClaimVerifierConsumerContractParams,
    ClaimVerifierConsumerContractPayload, ClaimVerifierConsumerContractSuccessReturn,
    ClaimVerifierConsumerRefusedFormCase, ClaimVerifierConsumerValueRefusalCase,
    ClaimVerifierProducerContractCase, ClaimVerifierProducerContractDeps,
    ClaimVerifierProducerContractFn, ClaimVerifierProducerContractFuture,
    ClaimVerifierProducerContractParams, ClaimVerifierProducerContractPayload,
    ClaimVerifierProducerContractSuccessReturn,
};
use super::mock::{ClaimVerifierCallDepsOverrides, build_claim_verifier_call_deps};

const fn default_active_dual_key_status() -> ClaimVerifierKeyStatusExpectation {
    ClaimVerifierKeyStatusExpectation::BaseDualSigned {
        pq_key_status: VerifierKeyStatus::Active,
        classical_key_status: VerifierKeyStatus::Active,
    }
}

/// Optional field overrides for [`build_claim_verifier_producer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct ClaimVerifierProducerContractDepsOverrides {
    /// Optional replacement [`ClaimVerifierCallDeps`].
    pub call_deps: Option<ClaimVerifierCallDeps>,
}

/// Builds a valid [`ClaimVerifierProducerContractDeps`] composing [`build_claim_verifier_call_deps`].
#[must_use]
pub fn build_claim_verifier_producer_contract_deps(
    overrides: ClaimVerifierProducerContractDepsOverrides,
) -> ClaimVerifierProducerContractDeps {
    ClaimVerifierProducerContractDeps {
        call_deps: overrides.call_deps.unwrap_or_else(|| {
            build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_claim_verifier_producer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierProducerContractParamsOverrides {
    /// Optional replacement [`ClaimVerifierMemberDeclaration`].
    pub declaration: Option<ClaimVerifierMemberDeclaration>,
    /// Optional replacement bound signature schemes (`None` defaults to `declaration.required_signature_schemes().clone()`).
    pub bound_signature_schemes: Option<BTreeSet<SignatureSchemeId>>,
}

/// Builds valid [`ClaimVerifierProducerContractParams`], defaulting omitted `bound_signature_schemes` to `declaration.required_signature_schemes().clone()`.
#[must_use]
pub fn build_claim_verifier_producer_contract_params(
    overrides: ClaimVerifierProducerContractParamsOverrides,
) -> ClaimVerifierProducerContractParams {
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_claim_verifier_member_declaration(
            ClaimVerifierMemberDeclarationConstructorParamsOverrides::default(),
        )
    });
    let bound_signature_schemes = overrides
        .bound_signature_schemes
        .unwrap_or_else(|| declaration.required_signature_schemes().clone());
    ClaimVerifierProducerContractParams {
        declaration,
        bound_signature_schemes,
    }
}

/// Optional field overrides for [`build_claim_verifier_producer_contract_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierProducerContractCaseOverrides {
    /// Optional replacement [`ClaimVerifierPlanParams`].
    pub plan_params: Option<ClaimVerifierPlanParams>,
    /// Optional replacement [`ClaimVerifierKeyStatusExpectation`].
    pub key_status_expectation: Option<ClaimVerifierKeyStatusExpectation>,
    /// Optional replacement move-only [`ClaimVerifierPayload`].
    pub payload: Option<ClaimVerifierPayload>,
}

/// Builds a valid move-only [`ClaimVerifierProducerContractCase`] aligned with the default declaration.
#[must_use]
pub fn build_claim_verifier_producer_contract_case(
    overrides: ClaimVerifierProducerContractCaseOverrides,
) -> ClaimVerifierProducerContractCase {
    ClaimVerifierProducerContractCase {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_claim_verifier_plan_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides::default(),
            )
        }),
        key_status_expectation: overrides
            .key_status_expectation
            .unwrap_or_else(default_active_dual_key_status),
        payload: overrides.payload.unwrap_or_else(|| {
            build_claim_verifier_payload(ClaimVerifierPayloadOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_claim_verifier_producer_contract_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierProducerContractPayloadOverrides {
    /// Optional replacement producer-contract cases (defaults to one built case).
    pub cases: Option<Vec<ClaimVerifierProducerContractCase>>,
}

/// Builds a valid move-only [`ClaimVerifierProducerContractPayload`] composing [`build_claim_verifier_producer_contract_case`].
#[must_use]
pub fn build_claim_verifier_producer_contract_payload(
    overrides: ClaimVerifierProducerContractPayloadOverrides,
) -> ClaimVerifierProducerContractPayload {
    ClaimVerifierProducerContractPayload {
        cases: overrides.cases.unwrap_or_else(|| {
            vec![build_claim_verifier_producer_contract_case(
                ClaimVerifierProducerContractCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_claim_verifier_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVerifierProducerContractSuccessReturnOverrides {
    /// Optional replacement verified case count (defaults to `1`).
    pub cases_verified: Option<usize>,
}

/// Builds a valid [`ClaimVerifierProducerContractSuccessReturn`].
#[must_use]
pub fn build_claim_verifier_producer_contract_success_return(
    overrides: ClaimVerifierProducerContractSuccessReturnOverrides,
) -> ClaimVerifierProducerContractSuccessReturn {
    ClaimVerifierProducerContractSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Standalone function mock matching [`ClaimVerifierProducerContractFn`] with zero extra parameters.
pub fn mock_run_claim_verifier_producer_contract<'a>(
    _deps: &'a ClaimVerifierProducerContractDeps,
    _params: ClaimVerifierProducerContractParams,
    _payload: ClaimVerifierProducerContractPayload,
) -> ClaimVerifierProducerContractFuture<'a> {
    Box::pin(ready(Ok(
        build_claim_verifier_producer_contract_success_return(
            ClaimVerifierProducerContractSuccessReturnOverrides::default(),
        ),
    )))
}

const _: ClaimVerifierProducerContractFn = mock_run_claim_verifier_producer_contract;

/// Optional field overrides for [`build_claim_verifier_consumer_contract_deps`].
#[derive(Clone, Debug, Default)]
pub struct ClaimVerifierConsumerContractDepsOverrides {
    /// Optional replacement [`ClaimVerifierCallDeps`].
    pub call_deps: Option<ClaimVerifierCallDeps>,
}

/// Builds a valid [`ClaimVerifierConsumerContractDeps`] composing [`build_claim_verifier_call_deps`].
#[must_use]
pub fn build_claim_verifier_consumer_contract_deps(
    overrides: ClaimVerifierConsumerContractDepsOverrides,
) -> ClaimVerifierConsumerContractDeps {
    ClaimVerifierConsumerContractDeps {
        call_deps: overrides.call_deps.unwrap_or_else(|| {
            build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_claim_verifier_consumer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierConsumerContractParamsOverrides {
    /// Optional replacement [`ClaimVerifierMemberDeclaration`].
    pub declaration: Option<ClaimVerifierMemberDeclaration>,
    /// Optional replacement bound signature schemes (`None` defaults to `declaration.required_signature_schemes().clone()`).
    pub bound_signature_schemes: Option<BTreeSet<SignatureSchemeId>>,
}

/// Builds valid [`ClaimVerifierConsumerContractParams`], defaulting omitted `bound_signature_schemes` to `declaration.required_signature_schemes().clone()`.
#[must_use]
pub fn build_claim_verifier_consumer_contract_params(
    overrides: ClaimVerifierConsumerContractParamsOverrides,
) -> ClaimVerifierConsumerContractParams {
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_claim_verifier_member_declaration(
            ClaimVerifierMemberDeclarationConstructorParamsOverrides::default(),
        )
    });
    let bound_signature_schemes = overrides
        .bound_signature_schemes
        .unwrap_or_else(|| declaration.required_signature_schemes().clone());
    ClaimVerifierConsumerContractParams {
        declaration,
        bound_signature_schemes,
    }
}

/// Optional field overrides for [`build_claim_verifier_consumer_refused_form_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierConsumerRefusedFormCaseOverrides {
    /// Optional replacement [`ClaimVerifierPlanParams`].
    pub plan_params: Option<ClaimVerifierPlanParams>,
    /// Optional replacement [`ClaimVerifierInputFormDescriptor`].
    pub input_form: Option<ClaimVerifierInputFormDescriptor>,
    /// Optional replacement [`ClaimVerifierKeyStatusExpectation`].
    pub key_status_expectation: Option<ClaimVerifierKeyStatusExpectation>,
    /// Optional replacement `Option<ClaimVerifierPayload>` (`None` defaults to `None`).
    pub runtime_payload: Option<Option<ClaimVerifierPayload>>,
}

/// Builds a valid move-only [`ClaimVerifierConsumerRefusedFormCase`] whose default `KeyQuery` input form is refused under the default `RequestVoucher` plan.
#[must_use]
pub fn build_claim_verifier_consumer_refused_form_case(
    overrides: ClaimVerifierConsumerRefusedFormCaseOverrides,
) -> ClaimVerifierConsumerRefusedFormCase {
    ClaimVerifierConsumerRefusedFormCase {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_claim_verifier_plan_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides::default(),
            )
        }),
        input_form: overrides.input_form.unwrap_or_else(|| {
            ClaimVerifierInputFormDescriptor::KeyQuery(build_verifier_key_query_input_form(
                VerifierKeyQueryInputFormOverrides::default(),
            ))
        }),
        key_status_expectation: overrides
            .key_status_expectation
            .unwrap_or(ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery),
        runtime_payload: overrides.runtime_payload.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_claim_verifier_consumer_value_refusal_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierConsumerValueRefusalCaseOverrides {
    /// Optional replacement [`ClaimVerifierPlanParams`].
    pub plan_params: Option<ClaimVerifierPlanParams>,
    /// Optional replacement [`ClaimVerifierKeyStatusExpectation`].
    pub key_status_expectation: Option<ClaimVerifierKeyStatusExpectation>,
    /// Optional replacement move-only [`ClaimVerifierPayload`].
    pub payload: Option<ClaimVerifierPayload>,
}

/// Builds a valid move-only [`ClaimVerifierConsumerValueRefusalCase`] under an accepted `VerifyVoucher` outer form descriptor.
#[must_use]
pub fn build_claim_verifier_consumer_value_refusal_case(
    overrides: ClaimVerifierConsumerValueRefusalCaseOverrides,
) -> ClaimVerifierConsumerValueRefusalCase {
    ClaimVerifierConsumerValueRefusalCase {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
                operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
                ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
            })
        }),
        key_status_expectation: overrides
            .key_status_expectation
            .unwrap_or_else(default_active_dual_key_status),
        payload: overrides.payload.unwrap_or_else(|| {
            build_claim_verifier_payload(ClaimVerifierPayloadOverrides {
                context: None,
                body: Some(ClaimVerifierPayloadBody::VoucherVerification(
                    build_claim_voucher_verification_input(
                        ClaimVoucherVerificationInputConstructorParamsOverrides::default(),
                    ),
                )),
            })
        }),
    }
}

/// Optional field overrides for [`build_claim_verifier_consumer_contract_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierConsumerContractPayloadOverrides {
    /// Optional replacement accepted cases (defaults to one built producer case).
    pub accepted_cases: Option<Vec<ClaimVerifierProducerContractCase>>,
    /// Optional replacement refused-form cases (defaults to one built refused-form case).
    pub refused_form_cases: Option<Vec<ClaimVerifierConsumerRefusedFormCase>>,
    /// Optional replacement value-refusal cases (defaults to one built value-refusal case).
    pub value_refusal_cases: Option<Vec<ClaimVerifierConsumerValueRefusalCase>>,
}

/// Builds a valid move-only [`ClaimVerifierConsumerContractPayload`] with one default case in each section.
#[must_use]
pub fn build_claim_verifier_consumer_contract_payload(
    overrides: ClaimVerifierConsumerContractPayloadOverrides,
) -> ClaimVerifierConsumerContractPayload {
    ClaimVerifierConsumerContractPayload {
        accepted_cases: overrides.accepted_cases.unwrap_or_else(|| {
            vec![build_claim_verifier_producer_contract_case(
                ClaimVerifierProducerContractCaseOverrides::default(),
            )]
        }),
        refused_form_cases: overrides.refused_form_cases.unwrap_or_else(|| {
            vec![build_claim_verifier_consumer_refused_form_case(
                ClaimVerifierConsumerRefusedFormCaseOverrides::default(),
            )]
        }),
        value_refusal_cases: overrides.value_refusal_cases.unwrap_or_else(|| {
            vec![build_claim_verifier_consumer_value_refusal_case(
                ClaimVerifierConsumerValueRefusalCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_claim_verifier_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVerifierConsumerContractSuccessReturnOverrides {
    /// Optional replacement verified accepted case count (defaults to `1`).
    pub accepted_cases_verified: Option<usize>,
    /// Optional replacement verified refused-form case count (defaults to `1`).
    pub refused_form_cases_verified: Option<usize>,
    /// Optional replacement verified value-refusal case count (defaults to `1`).
    pub value_refusal_cases_verified: Option<usize>,
}

/// Builds a valid [`ClaimVerifierConsumerContractSuccessReturn`].
#[must_use]
pub fn build_claim_verifier_consumer_contract_success_return(
    overrides: ClaimVerifierConsumerContractSuccessReturnOverrides,
) -> ClaimVerifierConsumerContractSuccessReturn {
    ClaimVerifierConsumerContractSuccessReturn {
        accepted_cases_verified: overrides.accepted_cases_verified.unwrap_or(1),
        refused_form_cases_verified: overrides.refused_form_cases_verified.unwrap_or(1),
        value_refusal_cases_verified: overrides.value_refusal_cases_verified.unwrap_or(1),
    }
}

/// Standalone function mock matching [`ClaimVerifierConsumerContractFn`] with zero extra parameters.
pub fn mock_run_claim_verifier_consumer_contract<'a>(
    _deps: &'a ClaimVerifierConsumerContractDeps,
    _params: ClaimVerifierConsumerContractParams,
    _payload: ClaimVerifierConsumerContractPayload,
) -> ClaimVerifierConsumerContractFuture<'a> {
    Box::pin(ready(Ok(
        build_claim_verifier_consumer_contract_success_return(
            ClaimVerifierConsumerContractSuccessReturnOverrides::default(),
        ),
    )))
}

const _: ClaimVerifierConsumerContractFn = mock_run_claim_verifier_consumer_contract;
