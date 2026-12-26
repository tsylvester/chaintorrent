//! Reusable four-slot port-contract verification runner [`run_chain_port_contract`] over `Arc<dyn IChainPort>`, `accept_chain`, and `call_chain` (`XA-06`, `EC-08`).

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind, OutputSlotCustodyMode,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;

use crate::acceptance::{
    ChainAcceptanceDeps, ChainAcceptanceParams, ChainAcceptancePayload, ChainSingleUseInspection,
    accept_chain,
};
use crate::call::{
    ChainCallDeps, ChainCallDepsConstructorParams, ChainCallInput, ChainCallOutput,
    ChainCallParams, ChainCallPayload, ChainEndpointOrdinal, ChainEndpointOrdinalConstructorParams,
    ChainInvocationEnvelope, ChainRegisteredEndpoint, ChainRegisteredEndpointConstructorParams,
    PRIMARY_CHAIN_ENDPOINT_INDEX, call_chain,
};
use crate::declaration::{
    ChainInputForms, ChainMemberDeclaration, ChainOperation, ChainStagePlanParams,
    ChainStagePlanParamsOverrides, ReadServiceDeclarationInputFormsOverrides,
    build_chain_stage_plan_params, build_read_service_declaration_input_forms,
};
use crate::ledger_views::{ChainIdentifier, ChainReadObservationContext};

use super::interface::{ChainPortScenarioSlot, ChainPortVerificationProfile};
use super::interface_contract::{
    ChainPortContractDeps, ChainPortContractFailure, ChainPortContractFuture,
    ChainPortContractParams, ChainPortContractPayload, ChainPortContractReturn,
    ChainPortContractSummary,
};
use super::mock_contract_ops::verify_twelve_post_admission_operations;
use super::mock_contract_verify::verify_scenario_slot;

pub(super) fn plan_for_operation(
    decl: &ChainMemberDeclaration,
    operation: ChainOperation,
    min_tier: SettlementTierIdentifier,
    is_priced: bool,
) -> ChainStagePlanParams {
    let chain = decl.identifier();
    let release_form = match chain {
        ChainIdentifier::Base => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainIdentifier::ChainPq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    };
    let archive_form = decl
        .admitted_archive_envelope_forms()
        .iter()
        .next()
        .copied()
        .unwrap_or(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe);
    build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(operation),
        expected_chain: Some(chain),
        required_access_scope: Some(decl.access_scope().clone()),
        release_compatibility_form: Some(release_form),
        minimum_settlement_tier: Some(min_tier),
        is_priced_deployment: Some(is_priced),
        observation_correlation_scope: Some(Some(ExecutionIdempotencyScopeKind::StageExecution)),
        expected_hash_card_form: Some(Some(
            DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
        )),
        expected_content_terms_form: Some(Some(ContentTermsFormDescriptor::RightsHolder)),
        expected_verifier_form: Some(Some(VerifierForm::Lnp22VeCat5RegimeB)),
        expected_payment_asset_form: Some(Some(PaymentAssetIdFormDescriptor::Caip19Native)),
        expected_archive_envelope_form: Some(Some(archive_form)),
        ..ChainStagePlanParamsOverrides::default()
    })
}

pub(super) fn checked_inc(val: usize) -> Result<usize, ChainPortContractFailure> {
    val.checked_add(1)
        .ok_or(ChainPortContractFailure::CounterOverflow)
}

pub(super) async fn run_call_and_replay<'a>(
    call_deps: &'a ChainCallDeps,
    params: ChainCallParams,
    observation_context: ChainReadObservationContext,
    make_input: impl Fn() -> ChainCallInput<'a>,
) -> Result<ChainCallOutput, ChainPortContractFailure> {
    let op = params.plan_params.operation();
    let first = call_chain(
        call_deps,
        params.clone(),
        ChainCallPayload {
            observation_context,
            envelope: ChainInvocationEnvelope::Fresh(Box::new(make_input())),
        },
    )
    .await
    .map_err(
        |err| ChainPortContractFailure::PostAdmissionOperationFailed {
            operation: op,
            disposition: err.disposition(),
        },
    )?;
    let second = call_chain(
        call_deps,
        params,
        ChainCallPayload {
            observation_context,
            envelope: ChainInvocationEnvelope::Fresh(Box::new(make_input())),
        },
    )
    .await
    .map_err(
        |err| ChainPortContractFailure::PostAdmissionOperationFailed {
            operation: op,
            disposition: err.disposition(),
        },
    )?;
    if first != second {
        return Err(ChainPortContractFailure::IdempotentReadReplayDrift { operation: op });
    }
    Ok(first)
}

async fn execute_contract(
    deps: &ChainPortContractDeps,
    params: ChainPortContractParams,
    payload: ChainPortContractPayload,
) -> ChainPortContractReturn {
    let required_slots: Vec<ChainPortScenarioSlot> = match params.verification_profile {
        ChainPortVerificationProfile::DeterministicFullMatrix => {
            ChainPortScenarioSlot::ALL.to_vec()
        }
        ChainPortVerificationProfile::LiveServiceSubset => {
            params.required_scenarios.iter().copied().collect()
        }
    };
    for &slot in &required_slots {
        if !deps.scenario_ports.contains_key(&slot) {
            return Err(ChainPortContractFailure::MissingScenarioPort { slot });
        }
    }

    let pre_fold_out = deps
        .active_port
        .read_service_declaration(
            payload.pre_fold_params.clone(),
            payload.pre_fold_payload.clone(),
        )
        .await
        .map_err(
            |_| ChainPortContractFailure::PreFoldDeclarationUnexpectedOutcome { slot: None },
        )?;
    let decl = pre_fold_out.member_declaration;
    if decl.identifier() != params.expected_chain {
        return Err(ChainPortContractFailure::PreFoldDeclarationUnexpectedOutcome { slot: None });
    }

    let pre_fold_plan = plan_for_operation(
        &decl,
        ChainOperation::ReadServiceDeclaration,
        payload.pre_fold_params.target_minimum_tier,
        false,
    );
    let pre_fold_forms = ChainInputForms::ReadServiceDeclaration(
        build_read_service_declaration_input_forms(ReadServiceDeclarationInputFormsOverrides {
            chain_identifier: Some(params.expected_chain),
            tls_profile_form: Some(payload.pre_fold_params.expected_tls_profile_form),
            ..ReadServiceDeclarationInputFormsOverrides::default()
        }),
    );
    accept_chain(
        &ChainAcceptanceDeps,
        ChainAcceptanceParams {
            declaration: decl.clone(),
            plan_params: pre_fold_plan,
        },
        ChainAcceptancePayload {
            input_forms: pre_fold_forms,
            execution_scope: IdempotencyScopeKind::StageExecution,
            output_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            single_use_inspection: ChainSingleUseInspection::FoldDeclarationOnly,
        },
    )
    .map_err(|source| ChainPortContractFailure::AcceptanceCheckFailed {
        operation: ChainOperation::ReadServiceDeclaration,
        source: Box::new(source),
    })?;

    let primary_ordinal = ChainEndpointOrdinal::try_new(ChainEndpointOrdinalConstructorParams {
        ordinal: PRIMARY_CHAIN_ENDPOINT_INDEX,
    })
    .map_err(|source| ChainPortContractFailure::CallDepsWiringRejected { source })?;
    let registered = ChainRegisteredEndpoint::try_new(ChainRegisteredEndpointConstructorParams {
        endpoint_ordinal: primary_ordinal,
        declaration: decl.clone(),
        port: Arc::clone(&deps.active_port),
    })
    .map_err(|source| ChainPortContractFailure::CallDepsWiringRejected { source })?;
    let call_deps = ChainCallDeps::try_new(ChainCallDepsConstructorParams {
        endpoints: vec![registered],
    })
    .map_err(|source| ChainPortContractFailure::CallDepsWiringRejected { source })?;

    let post_counts =
        verify_twelve_post_admission_operations(&call_deps, primary_ordinal, &decl, &payload)
            .await?;

    let mut scenario_slots_verified = 0_usize;
    for slot in required_slots {
        let Some(scenario_port) = deps.scenario_ports.get(&slot) else {
            return Err(ChainPortContractFailure::MissingScenarioPort { slot });
        };
        verify_scenario_slot(
            slot,
            scenario_port.as_ref(),
            deps.active_port.as_ref(),
            &decl,
            &payload,
        )
        .await?;
        scenario_slots_verified = checked_inc(scenario_slots_verified)?;
    }

    Ok(ChainPortContractSummary {
        chain_identifier: params.expected_chain,
        pre_fold_checks_verified: 1,
        post_admission_operations_verified: post_counts.ops_verified,
        scenario_slots_verified,
        idempotent_replays_verified: post_counts.replays_verified,
    })
}

/// Reusable four-slot port-contract verification runner verifying pre-fold `read_service_declaration`, `accept_chain`, all twelve post-admission `IChainPort` + `call_chain` operations, idempotent replays, non-consuming single-use borrows, and required `ChainPortScenarioSlot` ports (`XA-06`, `EC-08`).
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, EC-08, BRANCH-PORT-CONTRACT-PASS-AND-MOCK
/// // Contract: run_chain_port_contract verifies Base pre-fold declaration, all twelve post-admission operations, idempotent replays, and all sixteen scenario slots over Arc<dyn IChainPort>.
/// // Arrange: Base ChainPortSubstitute behind Arc<dyn IChainPort> plus default full-matrix contract deps, params, and payload.
/// // Act: poll run_chain_port_contract(&deps, params, payload).
/// // Assert: returns Ok with chain_identifier Base, 12 post-admission operations, 12 idempotent replays, and 16 scenario slots verified.
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use chain_port::ledger_views::ChainIdentifier;
/// use chain_port::port::IChainPort;
/// use chain_port::port_substitute::{
///     ChainPortContractDepsOverrides, ChainPortContractFailure, ChainPortContractParamsOverrides,
///     ChainPortContractPayloadOverrides, ChainPortScenarioSlot, ChainPortSubstituteOverrides,
///     RunChainPortContractFn, build_chain_port_contract_deps, build_chain_port_contract_params,
///     build_chain_port_contract_payload, build_chain_port_substitute, run_chain_port_contract,
/// };
///
/// fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
///     let waker = Waker::noop();
///     let mut cx = Context::from_waker(waker);
///     match future.as_mut().poll(&mut cx) {
///         Poll::Ready(val) => val,
///         Poll::Pending => panic!("ready future"),
///     }
/// }
///
/// // Arrange
/// let runner: RunChainPortContractFn = run_chain_port_contract;
/// let port: Arc<dyn IChainPort> = Arc::new(build_chain_port_substitute(
///     ChainPortSubstituteOverrides {
///         chain_identifier: Some(ChainIdentifier::Base),
///         ..Default::default()
///     },
/// ));
/// let deps = build_chain_port_contract_deps(port, ChainPortContractDepsOverrides::default());
/// let params = build_chain_port_contract_params(ChainPortContractParamsOverrides::default());
/// let payload = build_chain_port_contract_payload(ChainPortContractPayloadOverrides::default());
///
/// // Act
/// let summary = poll_ready(runner(&deps, params, payload))?;
///
/// // Assert
/// assert_eq!(summary.chain_identifier, ChainIdentifier::Base);
/// assert_eq!(summary.post_admission_operations_verified, 12);
/// assert_eq!(summary.idempotent_replays_verified, 12);
/// assert_eq!(summary.scenario_slots_verified, ChainPortScenarioSlot::ALL.len());
/// # Ok::<(), ChainPortContractFailure>(())
/// ```
pub fn run_chain_port_contract<'a>(
    deps: &'a ChainPortContractDeps,
    params: ChainPortContractParams,
    payload: ChainPortContractPayload,
) -> ChainPortContractFuture<'a> {
    Box::pin(execute_contract(deps, params, payload))
}
