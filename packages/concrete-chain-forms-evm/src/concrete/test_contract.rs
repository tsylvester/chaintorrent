//! Contract runner (`run_chain_forms_producer_contract`, `run_chain_forms_consumer_contract`, `call_chain_forms`) verification tests for [`super::EvmChainFormsConcrete`] (`CR-09@v2`, `LC-13`, `BS33`, `S32`, `X33`).

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use chain_forms_port::call::{
    ChainFormsCallDeps, ChainFormsCallParams, ChainFormsCallPayload,
    ChainFormsConsumerContractCheck, ChainFormsConsumerContractDeps,
    ChainFormsConsumerContractParams, ChainFormsConsumerContractPayload,
    ChainFormsConsumerRegressionCase, ChainFormsProducerContractCheck,
    ChainFormsProducerContractDeps, ChainFormsProducerContractParams,
    ChainFormsProducerContractPayload, ChainFormsProducerRegressionCase, call_chain_forms,
    run_chain_forms_consumer_contract, run_chain_forms_producer_contract,
};
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_forms_port::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams, ChainFormsOutput,
    DerivePrincipalInput, DerivePrincipalParamsOverrides, EvmPrincipalBindingInputOverrides,
    IChainFormsPort, build_derive_principal_params, build_evm_principal_binding_input,
};

use crate::declaration::EVM_CHAIN_FORMS_MEMBER_DECLARATION;

use super::{EvmChainFormsConcreteConstructorParamsOverrides, build_evm_chain_forms_concrete};

/// Covers: CR-09@v2, LC-13, BS33, S32, X33, BRANCH-DERIVE-PRINCIPAL-EVM-BYTES20-SUCCESS@v2, BRANCH-ENCODE-STATEMENT-DELIVERY-CHAINED-SCHNORR-SUCCESS@v2, BRANCH-ENCODE-STATEMENT-DELIVERY-UNCHAINED-LNP22-SUCCESS@v2, BRANCH-ENCODE-STATEMENT-DELIVERY-ALTERNATIVE-D-CONJUNCTIVE-SUCCESS@v2, BRANCH-ENCODE-STATEMENT-RECIPIENT-POP-SUCCESS@v2, BRANCH-ENCODE-UNSIGNED-INTENT-EIP712-SUCCESS@v2, BRANCH-ASSEMBLE-SIGNED-INTENT-EVM-EIP712-SUCCESS@v2, BRANCH-EXTRACT-SIGNED-INTENT-EVM-EIP712-SUCCESS@v2
/// Contract: EvmChainFormsConcrete satisfies the full chain-forms-port producer contract runner (with persisted regression replay and multi-sample seeded proptest cases) and dispatches cleanly through call_chain_forms.
/// Arrange: Arc<dyn IChainFormsPort> backed by EvmChainFormsConcrete, EVM_CHAIN_FORMS_MEMBER_DECLARATION, one persisted DerivePrincipal regression case, and deterministic ChaCha seed.
/// Act: execute call_chain_forms and run_chain_forms_producer_contract.
/// Assert: call_chain_forms returns ChainFormsOutput::DerivePrincipal and run_chain_forms_producer_contract passes every persisted and seeded producer check with cases_verified > 0.
#[test]
fn concrete_passes_call_chain_forms_and_producer_contract_runner()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let member: Arc<dyn IChainFormsPort> = Arc::new(build_evm_chain_forms_concrete(
        EvmChainFormsConcreteConstructorParamsOverrides::default(),
    ));
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let derive_params = build_derive_principal_params(DerivePrincipalParamsOverrides::default());
    let derive_input = DerivePrincipalInput::EvmAccount(build_evm_principal_binding_input(
        EvmPrincipalBindingInputOverrides::default(),
    ));
    let call_deps = ChainFormsCallDeps {
        members: BTreeMap::from([(ChainFormsIdentifier::Evm, Arc::clone(&member))]),
    };

    // Act
    let dispatched = call_chain_forms(
        &call_deps,
        ChainFormsCallParams {
            identifier: ChainFormsIdentifier::Evm,
            operation_params: ChainFormsOperationParams::DerivePrincipal(derive_params),
        },
        ChainFormsCallPayload {
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::DerivePrincipal(
                derive_input.clone(),
            )),
        },
    )?;
    let producer_outcome = run_chain_forms_producer_contract(
        &ChainFormsProducerContractDeps { member },
        ChainFormsProducerContractParams {
            declaration: EVM_CHAIN_FORMS_MEMBER_DECLARATION,
            proptest_cases: 4,
            seed: [0x2A_u8; 32],
        },
        ChainFormsProducerContractPayload {
            regression_cases: vec![ChainFormsProducerRegressionCase {
                check: ChainFormsProducerContractCheck::PrincipalDerivation,
                operation_params: ChainFormsOperationParams::DerivePrincipal(derive_params),
                idempotency_key: stage_key,
                input: ChainFormsInput::DerivePrincipal(derive_input),
            }],
        },
    )?;

    // Assert
    assert!(matches!(dispatched, ChainFormsOutput::DerivePrincipal(_)));
    assert_eq!(producer_outcome.identifier, ChainFormsIdentifier::Evm);
    assert!(producer_outcome.cases_verified >= 21);
    Ok(())
} // concrete_passes_call_chain_forms_and_producer_contract_runner

/// Covers: CR-09@v2, LC-13, BS33, S32, X33, BRANCH-DERIVE-PRINCIPAL-RESUME-BY-KEY-REFUSED@v2, BRANCH-DERIVE-PRINCIPAL-SLOT-OR-ACCEPTANCE-REFUSED@v2, BRANCH-DERIVE-PRINCIPAL-DECODE-OR-SUITE-REFUSED@v2, BRANCH-ENCODE-STATEMENT-RESUME-BY-KEY-REFUSED@v2, BRANCH-ENCODE-STATEMENT-SLOT-OR-ACCEPTANCE-REFUSED@v2, BRANCH-ENCODE-STATEMENT-DECODE-OR-BINDING-REFUSED@v2, BRANCH-ENCODE-UNSIGNED-INTENT-RESUME-BY-KEY-REFUSED@v2, BRANCH-ENCODE-UNSIGNED-INTENT-SLOT-OR-ACCEPTANCE-REFUSED@v2, BRANCH-ENCODE-UNSIGNED-INTENT-DECODE-OR-INVARIANT-REFUSED@v2, BRANCH-ASSEMBLE-SIGNED-INTENT-RESUME-BY-KEY-REFUSED@v2, BRANCH-ASSEMBLE-SIGNED-INTENT-SLOT-OR-ACCEPTANCE-REFUSED@v2, BRANCH-ASSEMBLE-SIGNED-INTENT-DECODE-AUTHORITY-OR-SIGNATURE-REFUSED@v2, BRANCH-EXTRACT-SIGNED-INTENT-RESUME-BY-KEY-REFUSED@v2, BRANCH-EXTRACT-SIGNED-INTENT-SLOT-OR-ACCEPTANCE-REFUSED@v2, BRANCH-EXTRACT-SIGNED-INTENT-DECODE-OR-AUTHORITY-REFUSED@v2
/// Contract: EvmChainFormsConcrete satisfies the full chain-forms-port consumer contract runner across accepted exact bounds, all unaccepted closed descriptors, outside-declared-limit values, shrinking arb_malformed_* encodings, and stateless ResumeByKey refusals.
/// Arrange: Arc<dyn IChainFormsPort> backed by EvmChainFormsConcrete, EVM_CHAIN_FORMS_MEMBER_DECLARATION, one persisted stateless ResumeByKey regression case, and deterministic ChaCha seed.
/// Act: execute run_chain_forms_consumer_contract.
/// Assert: consumer contract passes every boundary, unaccepted, malformed, and recovery check with identifier Evm and cases_verified > 0.
#[test]
fn concrete_passes_consumer_contract_runner() -> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let member: Arc<dyn IChainFormsPort> = Arc::new(build_evm_chain_forms_concrete(
        EvmChainFormsConcreteConstructorParamsOverrides::default(),
    ));
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let derive_params = build_derive_principal_params(DerivePrincipalParamsOverrides::default());

    // Act
    let consumer_outcome = run_chain_forms_consumer_contract(
        &ChainFormsConsumerContractDeps { member },
        ChainFormsConsumerContractParams {
            declaration: EVM_CHAIN_FORMS_MEMBER_DECLARATION,
            proptest_cases: 2,
            seed: [0x7C_u8; 32],
        },
        ChainFormsConsumerContractPayload {
            regression_cases: vec![ChainFormsConsumerRegressionCase {
                check: ChainFormsConsumerContractCheck::StatelessResumeKeyMismatch,
                operation_params: ChainFormsOperationParams::DerivePrincipal(derive_params),
                idempotency_key: stage_key,
                envelope: ChainFormsInvocationEnvelope::ResumeByKey,
                expected_single_use_count: 0,
            }],
        },
    )?;

    // Assert
    assert_eq!(consumer_outcome.identifier, ChainFormsIdentifier::Evm);
    assert!(consumer_outcome.cases_verified > 0);
    Ok(())
} // concrete_passes_consumer_contract_runner
