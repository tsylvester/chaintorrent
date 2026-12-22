//! Reusable `#[cfg(any(test, feature = "test-support"))]` owned-object `<Type>Overrides`, `build_<type>` builders, and production-typed function mocks for [`super`] (zero closed-enum builders, zero `port_substitute`, zero concrete or adapter fixture types).

use std::collections::BTreeMap;
use std::future::ready;

use protocol_products::compatibility_suite::UpstreamAttestationPresence;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexProductOverrides, PieceGeometryForm,
    PieceGeometryProductOverrides, build_group_index_product, build_piece_geometry_product,
};

use crate::acceptance::{AdmitPublishStageCompositionFn, admit_publish_stage_composition};
use crate::declaration::{
    PublishStageIdentifier, PublishStageInputForms, PublishStageInputFormsOverrides,
    PublishStageMemberDeclaration, PublishStageMemberDeclarationOverrides,
    PublishStageOperationKind, PublishStageOutputForms, PublishStageOutputFormsOverrides,
    PublishStagePlanParams, PublishStagePlanParamsOverrides, build_publish_stage_input_forms,
    build_publish_stage_member_declaration, build_publish_stage_output_forms,
    build_publish_stage_plan_params,
};
use crate::error::PublishStageSingleUseInput;
use crate::port::{
    BootstrapDependencyClosureOutputOverrides, BoxedPublishStagePort,
    DerivePublisherKeysInputOverrides, DerivePublisherKeysOutputOverrides,
    DerivedPieceGroupKeyMaterialOverrides, PublishDeploymentInputOverrides,
    PublishDeploymentOutputOverrides, PublishInvocationEnvelope, PublishStageCallFuture,
    PublishStageInput, PublishStageOutput, PublishStagePayload, PublishStagePayloadOverrides,
    SetDynamicPricingAndMintOutputOverrides, build_bootstrap_dependency_closure_output,
    build_derive_publisher_keys_input, build_derive_publisher_keys_output,
    build_derived_piece_group_key_material, build_publish_deployment_input,
    build_publish_deployment_output, build_publish_stage_payload,
    build_set_dynamic_pricing_and_mint_output,
};

use super::interface::{
    CallPublishStageFn, PublishStageCallDeps, PublishStageCallParams, PublishStageMemberBinding,
};
use super::interface_contract::{
    PublishStageConsumerContractDeps, PublishStageConsumerContractFuture,
    PublishStageConsumerContractParams, PublishStageConsumerContractPayload,
    PublishStageConsumerContractSuccessReturn, PublishStageConsumerRefusalCase,
    PublishStageProducerContractCase, PublishStageProducerContractDeps,
    PublishStageProducerContractFuture, PublishStageProducerContractParams,
    PublishStageProducerContractPayload, PublishStageProducerContractSuccessReturn,
};

fn default_coherent_publish_input_forms() -> PublishStageInputForms {
    build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        claim_voucher_form: Some(None),
        upstream_attestation_presence: Some(UpstreamAttestationPresence::RecordedAbsence),
        ..Default::default()
    })
}

fn default_coherent_publish_payload() -> PublishStagePayload {
    let chain_id = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(1),
    });
    let piece_geometry = build_piece_geometry_product(PieceGeometryProductOverrides {
        form: Some(PieceGeometryForm::EvmAbi {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        }),
        view: None,
    });
    build_publish_stage_payload(PublishStagePayloadOverrides {
        envelope: Some(PublishInvocationEnvelope::Fresh(
            PublishStageInput::PublishDeployment(Box::new(build_publish_deployment_input(
                PublishDeploymentInputOverrides {
                    chain_id: Some(chain_id),
                    piece_geometry: Some(piece_geometry),
                    ..Default::default()
                },
            ))),
        )),
        ..Default::default()
    })
}

/// Optional field overrides for [`build_publish_stage_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublishStageCallParamsOverrides {
    /// Optional replacement [`PublishStageIdentifier`].
    pub identifier: Option<PublishStageIdentifier>,
    /// Optional replacement fold-admitted [`PublishStagePlanParams`].
    pub plan_params: Option<PublishStagePlanParams>,
    /// Optional replacement declared [`PublishStageInputForms`].
    pub input_forms: Option<PublishStageInputForms>,
}

/// Builds a valid [`PublishStageCallParams`] coherent with default `PublishDeployment` payload and plan defaults.
#[must_use]
pub fn build_publish_stage_call_params(
    overrides: PublishStageCallParamsOverrides,
) -> PublishStageCallParams {
    PublishStageCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(PublishStageIdentifier::ExplicitPublisher),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_publish_stage_plan_params(PublishStagePlanParamsOverrides::default())
        }),
        input_forms: overrides
            .input_forms
            .unwrap_or_else(default_coherent_publish_input_forms),
    }
}

/// Optional field overrides for [`build_publish_stage_member_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublishStageMemberBindingOverrides {
    /// Optional replacement static [`PublishStageMemberDeclaration`].
    pub declaration: Option<PublishStageMemberDeclaration>,
}

/// Builds a valid [`PublishStageMemberBinding`] taking handed [`BoxedPublishStagePort`] ahead of `overrides`.
#[must_use]
pub fn build_publish_stage_member_binding(
    port: BoxedPublishStagePort,
    overrides: PublishStageMemberBindingOverrides,
) -> PublishStageMemberBinding {
    PublishStageMemberBinding {
        declaration:
            overrides.declaration.unwrap_or_else(|| {
                build_publish_stage_member_declaration(
                    PublishStageMemberDeclarationOverrides::default(),
                )
            }),
        port,
    }
}

/// Optional field overrides for [`build_publish_stage_call_deps`].
#[derive(Default)]
pub struct PublishStageCallDepsOverrides {
    /// Optional replacement registered member map (defaults to empty `BTreeMap::new()`).
    pub members: Option<BTreeMap<PublishStageIdentifier, PublishStageMemberBinding>>,
    /// Optional replacement acceptance collaborator (defaults to [`admit_publish_stage_composition`]).
    pub admit_composition: Option<AdmitPublishStageCompositionFn>,
}

/// Builds a valid [`PublishStageCallDeps`] defaulting `members` to `BTreeMap::new()` and `admit_composition` to [`admit_publish_stage_composition`].
#[must_use]
pub fn build_publish_stage_call_deps(
    overrides: PublishStageCallDepsOverrides,
) -> PublishStageCallDeps {
    PublishStageCallDeps {
        members: overrides.members.unwrap_or_default(),
        admit_composition: overrides
            .admit_composition
            .unwrap_or(admit_publish_stage_composition),
    }
}

/// Optional field overrides for [`build_publish_stage_producer_contract_deps`].
#[derive(Default)]
pub struct PublishStageProducerContractDepsOverrides {
    /// Optional replacement [`CallPublishStageFn`] (defaults to [`super::call_publish_stage`]).
    pub call_publish_stage: Option<CallPublishStageFn>,
}

/// Builds a valid [`PublishStageProducerContractDeps`] taking handed `&'a PublishStageCallDeps` ahead of `overrides`.
#[must_use]
pub fn build_publish_stage_producer_contract_deps<'a>(
    call_deps: &'a PublishStageCallDeps,
    overrides: PublishStageProducerContractDepsOverrides,
) -> PublishStageProducerContractDeps<'a> {
    PublishStageProducerContractDeps {
        call_deps,
        call_publish_stage: overrides
            .call_publish_stage
            .unwrap_or(super::call_publish_stage),
    }
}

/// Optional field overrides for [`build_publish_stage_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublishStageProducerContractParamsOverrides {
    /// Optional replacement target [`PublishStageIdentifier`].
    pub identifier: Option<PublishStageIdentifier>,
}

/// Builds a valid [`PublishStageProducerContractParams`] targeting [`PublishStageIdentifier::ExplicitPublisher`].
#[must_use]
pub fn build_publish_stage_producer_contract_params(
    overrides: PublishStageProducerContractParamsOverrides,
) -> PublishStageProducerContractParams {
    PublishStageProducerContractParams {
        identifier: overrides
            .identifier
            .unwrap_or(PublishStageIdentifier::ExplicitPublisher),
    }
}

/// Optional field overrides for [`build_publish_stage_producer_contract_case`].
#[derive(Default)]
pub struct PublishStageProducerContractCaseOverrides {
    /// Optional replacement fold-admitted [`PublishStagePlanParams`].
    pub plan_params: Option<PublishStagePlanParams>,
    /// Optional replacement declared [`PublishStageInputForms`].
    pub input_forms: Option<PublishStageInputForms>,
    /// Optional replacement move-only [`PublishStagePayload`].
    pub payload: Option<PublishStagePayload>,
}

/// Builds a valid move-only [`PublishStageProducerContractCase`] coherent on default `PublishDeployment`.
#[must_use]
pub fn build_publish_stage_producer_contract_case(
    overrides: PublishStageProducerContractCaseOverrides,
) -> PublishStageProducerContractCase {
    PublishStageProducerContractCase {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_publish_stage_plan_params(PublishStagePlanParamsOverrides::default())
        }),
        input_forms: overrides
            .input_forms
            .unwrap_or_else(default_coherent_publish_input_forms),
        payload: overrides
            .payload
            .unwrap_or_else(default_coherent_publish_payload),
    }
}

/// Optional field overrides for [`build_publish_stage_producer_contract_payload`].
#[derive(Default)]
pub struct PublishStageProducerContractPayloadOverrides {
    /// Optional replacement ordered producer-contract case list.
    pub cases: Option<Vec<PublishStageProducerContractCase>>,
}

/// Builds a valid non-empty move-only [`PublishStageProducerContractPayload`].
#[must_use]
pub fn build_publish_stage_producer_contract_payload(
    overrides: PublishStageProducerContractPayloadOverrides,
) -> PublishStageProducerContractPayload {
    PublishStageProducerContractPayload {
        cases: overrides.cases.unwrap_or_else(|| {
            vec![build_publish_stage_producer_contract_case(
                PublishStageProducerContractCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_publish_stage_producer_contract_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublishStageProducerContractSuccessReturnOverrides {
    /// Optional replacement verified case count.
    pub verified_case_count: Option<usize>,
    /// Optional replacement verified output forms sequence.
    pub verified_output_forms: Option<Vec<PublishStageOutputForms>>,
}

/// Builds a valid [`PublishStageProducerContractSuccessReturn`] with one verified default output form.
#[must_use]
pub fn build_publish_stage_producer_contract_success_return(
    overrides: PublishStageProducerContractSuccessReturnOverrides,
) -> PublishStageProducerContractSuccessReturn {
    PublishStageProducerContractSuccessReturn {
        verified_case_count: overrides.verified_case_count.unwrap_or(1_usize),
        verified_output_forms: overrides.verified_output_forms.unwrap_or_else(|| {
            vec![build_publish_stage_output_forms(
                PublishStageOutputFormsOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_publish_stage_consumer_contract_deps`].
#[derive(Default)]
pub struct PublishStageConsumerContractDepsOverrides {
    /// Optional replacement [`CallPublishStageFn`] (defaults to [`super::call_publish_stage`]).
    pub call_publish_stage: Option<CallPublishStageFn>,
}

/// Builds a valid [`PublishStageConsumerContractDeps`] taking handed `&'a PublishStageCallDeps` ahead of `overrides`.
#[must_use]
pub fn build_publish_stage_consumer_contract_deps<'a>(
    call_deps: &'a PublishStageCallDeps,
    overrides: PublishStageConsumerContractDepsOverrides,
) -> PublishStageConsumerContractDeps<'a> {
    PublishStageConsumerContractDeps {
        call_deps,
        call_publish_stage: overrides
            .call_publish_stage
            .unwrap_or(super::call_publish_stage),
    }
}

/// Optional field overrides for [`build_publish_stage_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublishStageConsumerContractParamsOverrides {
    /// Optional replacement target [`PublishStageIdentifier`].
    pub identifier: Option<PublishStageIdentifier>,
}

/// Builds a valid [`PublishStageConsumerContractParams`] targeting [`PublishStageIdentifier::ExplicitPublisher`].
#[must_use]
pub fn build_publish_stage_consumer_contract_params(
    overrides: PublishStageConsumerContractParamsOverrides,
) -> PublishStageConsumerContractParams {
    PublishStageConsumerContractParams {
        identifier: overrides
            .identifier
            .unwrap_or(PublishStageIdentifier::ExplicitPublisher),
    }
}

/// Optional field overrides for [`build_publish_stage_consumer_refusal_case`].
#[derive(Default)]
pub struct PublishStageConsumerRefusalCaseOverrides {
    /// Optional replacement [`PublishStagePlanParams`].
    pub plan_params: Option<PublishStagePlanParams>,
    /// Optional replacement [`PublishStageInputForms`].
    pub input_forms: Option<PublishStageInputForms>,
    /// Optional replacement move-only [`PublishStagePayload`].
    pub payload: Option<PublishStagePayload>,
    /// Optional replacement `Option<Vec<PublishStageSingleUseInput>>` for constant-time recovery checking.
    pub expected_recovered_single_use_inputs: Option<Option<Vec<PublishStageSingleUseInput>>>,
}

/// Builds a valid move-only [`PublishStageConsumerRefusalCase`] whose `Fresh(DerivePublisherKeys)` payload conflicts with its `PublishDeployment` plan parameters so pre-dispatch verification refuses with `ValueRefusal`.
#[must_use]
pub fn build_publish_stage_consumer_refusal_case(
    overrides: PublishStageConsumerRefusalCaseOverrides,
) -> PublishStageConsumerRefusalCase {
    PublishStageConsumerRefusalCase {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_publish_stage_plan_params(PublishStagePlanParamsOverrides::default())
        }),
        input_forms: overrides
            .input_forms
            .unwrap_or_else(default_coherent_publish_input_forms),
        payload: overrides.payload.unwrap_or_else(|| {
            build_publish_stage_payload(PublishStagePayloadOverrides {
                envelope: Some(PublishInvocationEnvelope::Fresh(
                    PublishStageInput::DerivePublisherKeys(Box::new(
                        build_derive_publisher_keys_input(
                            DerivePublisherKeysInputOverrides::default(),
                        ),
                    )),
                )),
                ..Default::default()
            })
        }),
        expected_recovered_single_use_inputs: overrides
            .expected_recovered_single_use_inputs
            .unwrap_or(None),
    }
}

/// Optional field overrides for [`build_publish_stage_consumer_contract_payload`].
#[derive(Default)]
pub struct PublishStageConsumerContractPayloadOverrides {
    /// Optional replacement accepted-form cases.
    pub accepted_cases: Option<Vec<PublishStageProducerContractCase>>,
    /// Optional replacement unaccepted-form refusal cases.
    pub unaccepted_form_cases: Option<Vec<PublishStageConsumerRefusalCase>>,
    /// Optional replacement at-declared-bound cases.
    pub at_bound_cases: Option<Vec<PublishStageProducerContractCase>>,
    /// Optional replacement outside-declared-bound refusal cases.
    pub outside_bound_cases: Option<Vec<PublishStageConsumerRefusalCase>>,
    /// Optional replacement malformed-encoding refusal cases.
    pub malformed_encoding_cases: Option<Vec<PublishStageConsumerRefusalCase>>,
}

/// Builds a valid move-only [`PublishStageConsumerContractPayload`] with one coherent case in each of the five mandatory sections.
#[must_use]
pub fn build_publish_stage_consumer_contract_payload(
    overrides: PublishStageConsumerContractPayloadOverrides,
) -> PublishStageConsumerContractPayload {
    PublishStageConsumerContractPayload {
        accepted_cases: overrides.accepted_cases.unwrap_or_else(|| {
            vec![build_publish_stage_producer_contract_case(
                PublishStageProducerContractCaseOverrides::default(),
            )]
        }),
        unaccepted_form_cases: overrides.unaccepted_form_cases.unwrap_or_else(|| {
            vec![build_publish_stage_consumer_refusal_case(
                PublishStageConsumerRefusalCaseOverrides::default(),
            )]
        }),
        at_bound_cases: overrides.at_bound_cases.unwrap_or_else(|| {
            vec![build_publish_stage_producer_contract_case(
                PublishStageProducerContractCaseOverrides::default(),
            )]
        }),
        outside_bound_cases: overrides.outside_bound_cases.unwrap_or_else(|| {
            vec![build_publish_stage_consumer_refusal_case(
                PublishStageConsumerRefusalCaseOverrides::default(),
            )]
        }),
        malformed_encoding_cases: overrides.malformed_encoding_cases.unwrap_or_else(|| {
            vec![build_publish_stage_consumer_refusal_case(
                PublishStageConsumerRefusalCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_publish_stage_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublishStageConsumerContractSuccessReturnOverrides {
    /// Optional replacement verified accepted-form count.
    pub verified_accepted_count: Option<usize>,
    /// Optional replacement verified unaccepted-form refusal count.
    pub verified_unaccepted_refusal_count: Option<usize>,
    /// Optional replacement verified at-bound count.
    pub verified_at_bound_count: Option<usize>,
    /// Optional replacement verified outside-bound refusal count.
    pub verified_outside_bound_refusal_count: Option<usize>,
    /// Optional replacement verified malformed-encoding refusal count.
    pub verified_malformed_refusal_count: Option<usize>,
}

/// Builds a valid [`PublishStageConsumerContractSuccessReturn`] with one verified case per section.
#[must_use]
pub fn build_publish_stage_consumer_contract_success_return(
    overrides: PublishStageConsumerContractSuccessReturnOverrides,
) -> PublishStageConsumerContractSuccessReturn {
    PublishStageConsumerContractSuccessReturn {
        verified_accepted_count: overrides.verified_accepted_count.unwrap_or(1_usize),
        verified_unaccepted_refusal_count: overrides
            .verified_unaccepted_refusal_count
            .unwrap_or(1_usize),
        verified_at_bound_count: overrides.verified_at_bound_count.unwrap_or(1_usize),
        verified_outside_bound_refusal_count: overrides
            .verified_outside_bound_refusal_count
            .unwrap_or(1_usize),
        verified_malformed_refusal_count: overrides
            .verified_malformed_refusal_count
            .unwrap_or(1_usize),
    }
}

/// Production-typed standalone function mock matching [`CallPublishStageFn`] with zero extra parameters, returning an operation-aligned `Ok(PublishStageOutput)`.
pub fn mock_call_publish_stage<'a>(
    _deps: &'a PublishStageCallDeps,
    params: PublishStageCallParams,
    _payload: PublishStagePayload,
) -> PublishStageCallFuture<'a> {
    let output = match params.plan_params.operation() {
        PublishStageOperationKind::DerivePublisherKeys => {
            PublishStageOutput::DerivePublisherKeys(Box::new(build_derive_publisher_keys_output(
                DerivePublisherKeysOutputOverrides {
                    derived_group_keys: Some(vec![build_derived_piece_group_key_material(
                        DerivedPieceGroupKeyMaterialOverrides {
                            group_index: Some(build_group_index_product(
                                GroupIndexProductOverrides {
                                    form: Some(params.input_forms.group_index_form()),
                                    view: None,
                                },
                            )),
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            )))
        }
        PublishStageOperationKind::PublishDeployment => {
            PublishStageOutput::PublishDeployment(Box::new(build_publish_deployment_output(
                PublishDeploymentOutputOverrides::default(),
            )))
        }
        PublishStageOperationKind::BootstrapDependencyClosure => {
            PublishStageOutput::BootstrapDependencyClosure(Box::new(
                build_bootstrap_dependency_closure_output(
                    BootstrapDependencyClosureOutputOverrides::default(),
                ),
            ))
        }
        PublishStageOperationKind::SetDynamicPricingAndMint => {
            PublishStageOutput::SetDynamicPricingAndMint(Box::new(
                build_set_dynamic_pricing_and_mint_output(
                    SetDynamicPricingAndMintOutputOverrides::default(),
                ),
            ))
        }
    };
    Box::pin(ready(Ok(output)))
}

/// Production-typed standalone function mock matching [`super::RunPublishStageProducerContractFn`] with zero extra parameters.
pub fn mock_run_publish_stage_producer_contract<'a>(
    _deps: &'a PublishStageProducerContractDeps<'a>,
    _params: PublishStageProducerContractParams,
    _payload: PublishStageProducerContractPayload,
) -> PublishStageProducerContractFuture<'a> {
    Box::pin(ready(Ok(
        build_publish_stage_producer_contract_success_return(
            PublishStageProducerContractSuccessReturnOverrides::default(),
        ),
    )))
}

/// Production-typed standalone function mock matching [`super::RunPublishStageConsumerContractFn`] with zero extra parameters.
pub fn mock_run_publish_stage_consumer_contract<'a>(
    _deps: &'a PublishStageConsumerContractDeps<'a>,
    _params: PublishStageConsumerContractParams,
    _payload: PublishStageConsumerContractPayload,
) -> PublishStageConsumerContractFuture<'a> {
    Box::pin(ready(Ok(
        build_publish_stage_consumer_contract_success_return(
            PublishStageConsumerContractSuccessReturnOverrides::default(),
        ),
    )))
}
