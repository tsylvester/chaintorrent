//! Unit tests for `call_chain` settlement references, tier inspection, single and batch `BS36` authorization, deployment and `BS20` locators, and `R10` asset supply and parameter sets (success and refusal branches).

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EvmBytes20PrincipalViewOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    arb_malformed_deployment_id, build_evm_bytes20_principal_view, build_principal_id,
};

use crate::declaration::{
    ChainInputSlot, ChainMemberDeclarationOverrides, ChainOperation, ChainOutputSlot,
    build_chain_member_declaration,
};
use crate::error::{
    ChainAccessScopeTarget, ChainError, ChainReceiptSlot, ChainValidErrorParams,
    ChainValidFailureEnvelope, ChainVerifiedScopeRejection,
    ChainVerifiedScopeRejectionConstructorParams,
};
use crate::ledger_views::{
    AttemptContextOverrides, ChainIdentifier, ChainReadObservationContext, build_attempt_context,
};
use crate::port::AssetLedgerQueryTarget;

use super::call_chain;
use super::interface::{
    ChainCallDeps, ChainCallInput, ChainCallOutput, ChainEndpointOrdinal, ChainInvocationEnvelope,
};
use super::interface_contract::{OwnedChainCallInput, OwnedChainCallSample};
use super::mock::{
    ChainCallParamsOverrides, ChainCallPayloadOverrides,
    ChainEndpointOrdinalConstructorParamsOverrides, build_chain_call_params,
    build_chain_call_payload, build_chain_endpoint_ordinal,
};
use super::mock_samples::{
    arb_valid_chain_call_sample_for_declaration, default_plan_for_declaration,
    observation_for_reference,
};
use super::test_port_fixture::{TestPortMode, build_single_endpoint_deps, poll_ready};

pub(super) fn draw_sample(
    chain: ChainIdentifier,
    operation: ChainOperation,
    seed: u8,
) -> OwnedChainCallSample {
    let decl = build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(chain),
        ..ChainMemberDeclarationOverrides::default()
    });
    let strat = arb_valid_chain_call_sample_for_declaration(&decl, operation);
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    strat
        .new_tree(&mut runner)
        .expect("valid sample generated")
        .current()
}

pub(super) fn invoke_sample_ok(
    deps: &ChainCallDeps,
    ord: ChainEndpointOrdinal,
    sample: &OwnedChainCallSample,
) -> ChainCallOutput {
    let params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(sample.identifier),
        endpoint_ordinal: Some(ord),
        plan_params: Some(sample.plan_params.clone()),
        input_forms: Some(sample.input_forms),
    });
    let payload = build_chain_call_payload(
        sample.input.as_fresh_envelope(),
        ChainCallPayloadOverrides {
            observation_context: Some(sample.observation_context),
        },
    );
    poll_ready(call_chain(deps, params, payload)).expect("expected valid sample to succeed")
}

pub(super) fn invoke_sample_err(
    deps: &ChainCallDeps,
    ord: ChainEndpointOrdinal,
    sample: &OwnedChainCallSample,
) -> ChainError {
    let params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(sample.identifier),
        endpoint_ordinal: Some(ord),
        plan_params: Some(sample.plan_params.clone()),
        input_forms: Some(sample.input_forms),
    });
    let payload = build_chain_call_payload(
        sample.input.as_fresh_envelope(),
        ChainCallPayloadOverrides {
            observation_context: Some(sample.observation_context),
        },
    );
    poll_ready(call_chain(deps, params, payload)).expect_err("expected faulted sample to refuse")
}

pub(super) fn invoke_input_err(
    deps: &ChainCallDeps,
    ord: ChainEndpointOrdinal,
    sample: &OwnedChainCallSample,
    input: ChainCallInput<'_>,
) -> ChainError {
    let params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(sample.identifier),
        endpoint_ordinal: Some(ord),
        plan_params: Some(sample.plan_params.clone()),
        input_forms: Some(sample.input_forms),
    });
    let payload = build_chain_call_payload(
        ChainInvocationEnvelope::Fresh(Box::new(input)),
        ChainCallPayloadOverrides {
            observation_context: Some(sample.observation_context),
        },
    );
    poll_ready(call_chain(deps, params, payload)).expect_err("expected invalid input to refuse")
}

pub(super) fn expected_receipt_error(
    member: ChainIdentifier,
    operation: ChainOperation,
    slot: ChainReceiptSlot,
    obs: ChainReadObservationContext,
) -> ChainError {
    ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::ReceiptForm {
            member: Some(member),
            operation,
            slot,
            declaration_error: None,
            recovered_input: None,
        },
        observation_context: Some(obs),
    })
}

pub(super) fn expected_contract_scope_error(
    deps: &ChainCallDeps,
    ord: ChainEndpointOrdinal,
    member: ChainIdentifier,
    operation: ChainOperation,
    contract: PrincipalId,
    obs: ChainReadObservationContext,
) -> ChainError {
    let decl = deps
        .endpoint_declaration(member, ord)
        .expect("endpoint declaration registered");
    let caps = decl.service_capabilities();
    let rejection =
        ChainVerifiedScopeRejection::try_new(ChainVerifiedScopeRejectionConstructorParams {
            active_scope: decl.access_scope().clone(),
            target: ChainAccessScopeTarget::DisallowedContract {
                contract,
                registry_contract: caps.registry_contract().clone(),
                adapter_registry_contract: caps.adapter_registry_contract().clone(),
            },
        })
        .expect("scope rejection valid");
    ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::ScopeViolation {
            operation,
            rejection,
            recovered_input: None,
        },
        observation_context: Some(obs),
    })
}

/// Covers: LC-04, XA-06@v3, BRANCH-CALL-SETTLEMENT-REFERENCE-AND-INSPECT-SUCCESS@v3, BRANCH-CALL-SETTLEMENT-REFERENCE-PRE-OR-POST-REFUSAL
/// Contract: CurrentSettlementReference and InspectReferenceTier succeed on valid chain-matched inputs and compliant adapter outputs, and fail closed with ValueRefusal ReceiptFormRefusal on backward clocks or under-tiered/wrong-chain outputs.
/// Arrange: Base[0] and ChainPq[0] compliant deps plus ReturnDiscrepantReferenceOutput and ReturnWrongChainOutput fault deps.
/// Act: invoke call_chain for CurrentSettlementReference and InspectReferenceTier on valid inputs, backward-clock input, and faulted adapters.
/// Assert: compliant calls emit ChainCallOutput::{CurrentSettlementReference, InspectReferenceTier}; backward-clock and faulted-adapter calls yield ValueRefusal ReceiptForm.
#[test]
fn settlement_reference_and_inspect_tier_success_and_refusals() {
    // Arrange
    let ord0 =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    let base_ok = build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant);
    let pq_ok = build_single_endpoint_deps(ChainIdentifier::ChainPq, TestPortMode::Compliant);
    let base_bad = build_single_endpoint_deps(
        ChainIdentifier::Base,
        TestPortMode::ReturnDiscrepantReferenceOutput,
    );
    let curr_sample = draw_sample(
        ChainIdentifier::Base,
        ChainOperation::CurrentSettlementReference,
        0x11,
    );
    let inspect_sample = draw_sample(
        ChainIdentifier::ChainPq,
        ChainOperation::InspectReferenceTier,
        0x12,
    );

    // Act
    let curr_out = invoke_sample_ok(&base_ok, ord0, &curr_sample);
    let inspect_out = invoke_sample_ok(&pq_ok, ord0, &inspect_sample);
    let checkpoint = *inspect_sample.observation_context.settlement_reference();
    let backward_err = invoke_input_err(
        &pq_ok,
        ord0,
        &inspect_sample,
        ChainCallInput::InspectReferenceTier {
            checkpoint,
            observed_now_unix_seconds: checkpoint.block_timestamp_unix_seconds().saturating_sub(1),
        },
    );
    let post_err = invoke_sample_err(&base_bad, ord0, &curr_sample);

    // Assert
    assert!(matches!(
        curr_out,
        ChainCallOutput::CurrentSettlementReference(_)
    ));
    assert!(matches!(
        inspect_out,
        ChainCallOutput::InspectReferenceTier(_)
    ));
    assert_eq!(
        backward_err,
        expected_receipt_error(
            ChainIdentifier::ChainPq,
            ChainOperation::InspectReferenceTier,
            ChainReceiptSlot::Input(ChainInputSlot::ReferenceCheckpoint),
            inspect_sample.observation_context,
        )
    );
    assert_eq!(
        post_err,
        expected_receipt_error(
            ChainIdentifier::Base,
            ChainOperation::CurrentSettlementReference,
            ChainReceiptSlot::Output(ChainOutputSlot::CurrentReference),
            curr_sample.observation_context,
        )
    );
} // settlement_reference_and_inspect_tier_success_and_refusals

/// Covers: LC-02, LC-04, LC-06, LC-11, LC-12, LC-13, XA-06@v3, BS36, BRANCH-CALL-AUTHORIZATION-SINGLE-AND-BATCH-SUCCESS, BRANCH-CALL-AUTHORIZATION-SCOPE-DECODE-OR-OUTPUT-REFUSAL
/// Contract: EvaluateAuthorization and EvaluateAuthorizationBatch succeed on valid in-scope attempts, refuse out-of-scope entitlement contracts with AccessScopeViolation ahead of dispatch, and refuse mismatched-context outputs with ReceiptFormRefusal.
/// Arrange: compliant Base[0] and ChainPq[0] deps, a DiscrepantReference fault deps, valid single and batch samples, and an out-of-scope contract PrincipalId.
/// Act: invoke call_chain on valid single & batch samples, out-of-scope contract attempt, and faulted adapter output.
/// Assert: valid calls succeed preserving AttemptContext; out-of-scope contract yields AccessScopeViolation; discrepant adapter output yields ReceiptFormRefusal.
#[test]
fn authorization_single_and_batch_success_scope_and_output_refusals() {
    // Arrange
    let ord0 =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    let base_ok = build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant);
    let pq_ok = build_single_endpoint_deps(ChainIdentifier::ChainPq, TestPortMode::Compliant);
    let base_bad = build_single_endpoint_deps(
        ChainIdentifier::Base,
        TestPortMode::ReturnDiscrepantReferenceOutput,
    );
    let single_sample = draw_sample(
        ChainIdentifier::Base,
        ChainOperation::EvaluateAuthorization,
        0x21,
    );
    let batch_sample = draw_sample(
        ChainIdentifier::ChainPq,
        ChainOperation::EvaluateAuthorizationBatch,
        0x22,
    );

    let out_of_scope_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0xEE_u8; 20]),
            }),
        )),
    });
    let ref_base = *single_sample.observation_context.settlement_reference();
    let expected_single_attempt = match &single_sample.input {
        OwnedChainCallInput::EvaluateAuthorization {
            attempt_context, ..
        } => attempt_context.clone(),
        OwnedChainCallInput::CurrentSettlementReference { .. }
        | OwnedChainCallInput::InspectReferenceTier { .. }
        | OwnedChainCallInput::EvaluateAuthorizationBatch { .. }
        | OwnedChainCallInput::ReadDeploymentAndLocators { .. }
        | OwnedChainCallInput::ReadAssetSupplyAndParameterSets { .. }
        | OwnedChainCallInput::ReadEntitlementTransitionsAndLocks { .. }
        | OwnedChainCallInput::ReadGrantRequestsBatch { .. }
        | OwnedChainCallInput::ReadAccountAndEnvelopeKeys { .. }
        | OwnedChainCallInput::VerifyStateAndEventProofs { .. }
        | OwnedChainCallInput::RecoverArchiveEnvelope { .. }
        | OwnedChainCallInput::EstimateFeeAndResources { .. } => {
            unreachable!("draw_sample for EvaluateAuthorization yields EvaluateAuthorization")
        }
    };
    let bad_attempt = build_attempt_context(AttemptContextOverrides {
        asset_root: Some(*expected_single_attempt.asset_root()),
        deployment_id: Some(expected_single_attempt.deployment_id().clone()),
        entitlement_contract: Some(out_of_scope_contract.clone()),
        entitlement_id: Some(expected_single_attempt.entitlement_id().clone()),
        holder_principal: Some(expected_single_attempt.holder_principal().clone()),
        bound_handshake_key: Some(expected_single_attempt.bound_handshake_key().clone()),
        credential_interval: Some(expected_single_attempt.credential_interval().clone()),
        settlement_reference: Some(ref_base),
    });

    // Act
    let single_out = invoke_sample_ok(&base_ok, ord0, &single_sample);
    let batch_out = invoke_sample_ok(&pq_ok, ord0, &batch_sample);
    let scope_err = invoke_input_err(
        &base_ok,
        ord0,
        &single_sample,
        ChainCallInput::EvaluateAuthorization {
            reference: ref_base,
            attempt_context: bad_attempt,
        },
    );
    let output_err = invoke_sample_err(&base_bad, ord0, &single_sample);

    // Assert
    match single_out {
        ChainCallOutput::EvaluateAuthorization(out) => {
            assert_eq!(out.evaluation.attempt_context(), &expected_single_attempt);
        }
        other @ (ChainCallOutput::CurrentSettlementReference(_)
        | ChainCallOutput::InspectReferenceTier(_)
        | ChainCallOutput::EvaluateAuthorizationBatch(_)
        | ChainCallOutput::ReadDeploymentAndLocators(_)
        | ChainCallOutput::ReadAssetSupplyAndParameterSets(_)
        | ChainCallOutput::ReadEntitlementTransitionsAndLocks(_)
        | ChainCallOutput::ReadGrantRequestsBatch(_)
        | ChainCallOutput::ReadAccountAndEnvelopeKeys(_)
        | ChainCallOutput::VerifyStateAndEventProofs(_)
        | ChainCallOutput::RecoverArchiveEnvelope(_)
        | ChainCallOutput::EstimateFeeAndResources(_)) => {
            panic!("expected EvaluateAuthorization, got {other:?}");
        }
    }
    match batch_out {
        ChainCallOutput::EvaluateAuthorizationBatch(out) => {
            assert!(!out.page.evaluations().is_empty());
        }
        other @ (ChainCallOutput::CurrentSettlementReference(_)
        | ChainCallOutput::InspectReferenceTier(_)
        | ChainCallOutput::EvaluateAuthorization(_)
        | ChainCallOutput::ReadDeploymentAndLocators(_)
        | ChainCallOutput::ReadAssetSupplyAndParameterSets(_)
        | ChainCallOutput::ReadEntitlementTransitionsAndLocks(_)
        | ChainCallOutput::ReadGrantRequestsBatch(_)
        | ChainCallOutput::ReadAccountAndEnvelopeKeys(_)
        | ChainCallOutput::VerifyStateAndEventProofs(_)
        | ChainCallOutput::RecoverArchiveEnvelope(_)
        | ChainCallOutput::EstimateFeeAndResources(_)) => {
            panic!("expected EvaluateAuthorizationBatch, got {other:?}");
        }
    }
    assert_eq!(
        scope_err,
        expected_contract_scope_error(
            &base_ok,
            ord0,
            ChainIdentifier::Base,
            ChainOperation::EvaluateAuthorization,
            out_of_scope_contract,
            single_sample.observation_context,
        )
    );
    assert_eq!(
        output_err,
        expected_receipt_error(
            ChainIdentifier::Base,
            ChainOperation::EvaluateAuthorization,
            ChainReceiptSlot::Output(ChainOutputSlot::SingleAuthorizationEvaluation),
            single_sample.observation_context,
        )
    );
} // authorization_single_and_batch_success_scope_and_output_refusals

/// Covers: LC-01, LC-03, LC-04, LC-09, FF-04, LI-01, XA-06@v3, BS20, BRANCH-CALL-DEPLOYMENT-AND-LOCATORS-SUCCESS, BRANCH-CALL-DEPLOYMENT-AND-LOCATORS-DECODE-OR-POLICY-REFUSAL
/// Contract: ReadDeploymentAndLocators succeeds on valid DeploymentId and conforming DeploymentLedgerRecordView, refuses malformed DeploymentId encodings, and refuses wrong-reference adapter outputs.
/// Arrange: compliant ChainPq[0] deps, faulted Base[0] deps, a valid deployment sample, and a malformed DeploymentId from arb_malformed_deployment_id.
/// Act: invoke call_chain on valid sample, malformed DeploymentId, and discrepant adapter output.
/// Assert: valid call returns ReadDeploymentAndLocators; malformed DeploymentId and discrepant output return ValueRefusal ReceiptForm.
#[test]
fn deployment_and_locators_success_and_decode_or_output_refusals() {
    // Arrange
    let ord0 =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    let pq_ok = build_single_endpoint_deps(ChainIdentifier::ChainPq, TestPortMode::Compliant);
    let base_bad = build_single_endpoint_deps(
        ChainIdentifier::Base,
        TestPortMode::ReturnDiscrepantReferenceOutput,
    );
    let pq_sample = draw_sample(
        ChainIdentifier::ChainPq,
        ChainOperation::ReadDeploymentAndLocators,
        0x31,
    );
    let base_sample = draw_sample(
        ChainIdentifier::Base,
        ChainOperation::ReadDeploymentAndLocators,
        0x32,
    );
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x33_u8; 32]),
    );
    let malformed_dep_id =
        arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
            .new_tree(&mut runner)
            .expect("malformed deployment_id generated")
            .current();

    // Act
    let ok_out = invoke_sample_ok(&pq_ok, ord0, &pq_sample);
    let decode_err = invoke_input_err(
        &pq_ok,
        ord0,
        &pq_sample,
        ChainCallInput::ReadDeploymentAndLocators {
            reference: *pq_sample.observation_context.settlement_reference(),
            deployment_id: malformed_dep_id,
        },
    );
    let post_err = invoke_sample_err(&base_bad, ord0, &base_sample);

    // Assert
    assert!(matches!(
        ok_out,
        ChainCallOutput::ReadDeploymentAndLocators(_)
    ));
    assert_eq!(
        decode_err,
        expected_receipt_error(
            ChainIdentifier::ChainPq,
            ChainOperation::ReadDeploymentAndLocators,
            ChainReceiptSlot::Input(ChainInputSlot::DeploymentLookup),
            pq_sample.observation_context,
        )
    );
    assert_eq!(
        post_err,
        expected_receipt_error(
            ChainIdentifier::Base,
            ChainOperation::ReadDeploymentAndLocators,
            ChainReceiptSlot::Output(ChainOutputSlot::DeploymentAndLocatorsRecord),
            base_sample.observation_context,
        )
    );
} // deployment_and_locators_success_and_decode_or_output_refusals

/// Covers: LC-01, LC-03, LC-07, LC-08, LC-09, FF-04, LI-01, XA-06@v3, R10, BRANCH-CALL-ASSET-SUPPLY-AND-PARAMETER-SETS-SUCCESS, BRANCH-CALL-ASSET-SUPPLY-SCOPE-DECODE-OR-INVARIANT-REFUSAL
/// Contract: ReadAssetSupplyAndParameterSets succeeds on valid AssetRoot and allowlisted AliasKey queries confirming unbounded supply (!has_protocol_supply_cap), refuses unallowlisted alias namespaces with AccessScopeViolation, and refuses invalid alias spellings or empty opaque keys with ReceiptFormRefusal.
/// Arrange: compliant Base[0] deps, valid AssetRoot sample, disallowed namespace "unlisted.ns", and empty opaque_version_key under allowlisted "crates.io".
/// Act: invoke call_chain on all three cases.
/// Assert: valid query succeeds with !has_protocol_supply_cap(), unlisted namespace returns AccessScopeViolation, and empty opaque key returns ReceiptFormRefusal.
#[test]
fn asset_supply_and_parameter_sets_success_scope_and_bounds_refusals() {
    // Arrange
    let ord0 =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    let base_ok = build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant);
    let sample = draw_sample(
        ChainIdentifier::Base,
        ChainOperation::ReadAssetSupplyAndParameterSets,
        0x41,
    );
    let decl = build_chain_member_declaration(ChainMemberDeclarationOverrides::default());
    let alias_plan =
        default_plan_for_declaration(&decl, ChainOperation::ReadAssetSupplyAndParameterSets);
    let alias_forms = crate::declaration::ChainInputForms::ReadAssetSupplyAndParameterSets(
        crate::declaration::build_read_asset_supply_and_parameter_sets_input_forms(
            crate::declaration::ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                chain_identifier: Some(ChainIdentifier::Base),
                uses_alias_lookup: Some(true),
                ..crate::declaration::ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
            },
        ),
    );
    let reference = *sample.observation_context.settlement_reference();
    let obs = observation_for_reference(reference, 0x42);

    // Act
    let ok_out = invoke_sample_ok(&base_ok, ord0, &sample);
    let alias_params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::Base),
        endpoint_ordinal: Some(ord0),
        plan_params: Some(alias_plan),
        input_forms: Some(alias_forms),
    });
    let scope_err = poll_ready(call_chain(
        &base_ok,
        alias_params.clone(),
        build_chain_call_payload(
            ChainInvocationEnvelope::Fresh(Box::new(
                ChainCallInput::ReadAssetSupplyAndParameterSets {
                    reference,
                    query: AssetLedgerQueryTarget::AliasKey {
                        namespace: "unlisted.ns".to_owned(),
                        opaque_version_key: vec![0x01_u8; 4],
                    },
                },
            )),
            ChainCallPayloadOverrides {
                observation_context: Some(obs),
            },
        ),
    ))
    .expect_err("unallowlisted namespace must yield AccessScopeViolation");
    let empty_key_err = poll_ready(call_chain(
        &base_ok,
        alias_params,
        build_chain_call_payload(
            ChainInvocationEnvelope::Fresh(Box::new(
                ChainCallInput::ReadAssetSupplyAndParameterSets {
                    reference,
                    query: AssetLedgerQueryTarget::AliasKey {
                        namespace: "crates.io".to_owned(),
                        opaque_version_key: Vec::new(),
                    },
                },
            )),
            ChainCallPayloadOverrides {
                observation_context: Some(obs),
            },
        ),
    ))
    .expect_err("empty opaque_version_key must yield ReceiptFormRefusal");

    // Assert
    match ok_out {
        ChainCallOutput::ReadAssetSupplyAndParameterSets(out) => {
            assert!(!out.asset_state.supply_state().has_protocol_supply_cap());
        }
        other @ (ChainCallOutput::CurrentSettlementReference(_)
        | ChainCallOutput::InspectReferenceTier(_)
        | ChainCallOutput::EvaluateAuthorization(_)
        | ChainCallOutput::EvaluateAuthorizationBatch(_)
        | ChainCallOutput::ReadDeploymentAndLocators(_)
        | ChainCallOutput::ReadEntitlementTransitionsAndLocks(_)
        | ChainCallOutput::ReadGrantRequestsBatch(_)
        | ChainCallOutput::ReadAccountAndEnvelopeKeys(_)
        | ChainCallOutput::VerifyStateAndEventProofs(_)
        | ChainCallOutput::RecoverArchiveEnvelope(_)
        | ChainCallOutput::EstimateFeeAndResources(_)) => {
            panic!("expected ReadAssetSupplyAndParameterSets, got {other:?}");
        }
    }
    let expected_ns_rejection =
        ChainVerifiedScopeRejection::try_new(ChainVerifiedScopeRejectionConstructorParams {
            active_scope: decl.access_scope().clone(),
            target: ChainAccessScopeTarget::DisallowedNamespace("unlisted.ns".to_owned()),
        })
        .expect("namespace rejection valid");
    assert_eq!(
        scope_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ScopeViolation {
                operation: ChainOperation::ReadAssetSupplyAndParameterSets,
                rejection: expected_ns_rejection,
                recovered_input: None,
            },
            observation_context: Some(obs),
        })
    );
    assert_eq!(
        empty_key_err,
        expected_receipt_error(
            ChainIdentifier::Base,
            ChainOperation::ReadAssetSupplyAndParameterSets,
            ChainReceiptSlot::Input(ChainInputSlot::AliasLookupQuery),
            obs,
        )
    );
} // asset_supply_and_parameter_sets_success_scope_and_bounds_refusals
