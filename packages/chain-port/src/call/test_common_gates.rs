//! Unit tests for `call_chain` common pre-dispatch gates (unselected chain/endpoint, pre-fold refusal, read-only resume refusal, operation/correlation/descriptor mismatches, borrowed single-use inspection refusal) and direct workspace `tracing` telemetry under `CHAIN_CALL_SPAN_TARGET`.

use std::sync::PoisonError;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, SignedIntentProductOverrides,
    build_signed_intent_product_from_custody,
};

use crate::declaration::{
    ChainInputForms, ChainInputSlot, ChainOperation, ChainStagePlanParamsOverrides,
    EstimateFeeAndResourcesInputFormsOverrides, EvaluateAuthorizationInputFormsOverrides,
    ReadServiceDeclarationInputFormsOverrides, ResourceEstimationInputForm,
    build_chain_stage_plan_params, build_estimate_fee_and_resources_input_forms,
    build_evaluate_authorization_input_forms, build_read_service_declaration_input_forms,
};
use crate::error::{
    ChainError, ChainReceiptSlot, ChainValidErrorParams, ChainValidFailureEnvelope,
};
use crate::ledger_views::{
    ChainIdentifier, ChainReadObservationContextOverrides, SettlementReferenceOverrides,
    build_chain_read_observation_context, build_settlement_reference,
};
use crate::port::ResourceEstimationTarget;

use super::call_chain;
use super::interface::{
    CHAIN_CALL_SPAN_TARGET, ChainCallInput, ChainInvocationEnvelope, PRIMARY_CHAIN_ENDPOINT_INDEX,
};
use super::mock::{
    ChainCallParamsOverrides, ChainCallPayloadOverrides,
    ChainEndpointOrdinalConstructorParamsOverrides, build_chain_call_params,
    build_chain_call_payload, build_chain_endpoint_ordinal,
};
use super::test_port_fixture::{TestPortMode, build_single_endpoint_deps, poll_ready};
use super::test_telemetry_harness::{CaptureSubscriber, TELEMETRY_LOCK};

/// Covers: XA-06, BRANCH-CALL-UNSELECTED-CHAIN-OR-ENDPOINT
/// Contract: call_chain refuses an unconfigured ChainIdentifier or out-of-range ChainEndpointOrdinal with UnselectedIdentifier inside the CHAIN_CALL_SPAN_TARGET tracing span without touching any adapter.
/// Arrange: ChainCallDeps configuring only Base[0], a call targeting ChainPq[0], and a call targeting Base[1].
/// Act: invoke call_chain on both unselected targets under CaptureSubscriber.
/// Assert: both return exact ValueRefusal UnselectedIdentifier ChainError preserving operation and observation_context, and tracing records spans under CHAIN_CALL_SPAN_TARGET.
#[test]
fn call_chain_refuses_unselected_chain_or_endpoint_and_emits_telemetry() {
    let _guard = TELEMETRY_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    // Arrange
    let deps = build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant);
    let ord0 = build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
        ordinal: Some(PRIMARY_CHAIN_ENDPOINT_INDEX),
    });
    let ord1 = build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
        ordinal: Some(1),
    });
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..SettlementReferenceOverrides::default()
    });
    let pq_obs = build_chain_read_observation_context(ChainReadObservationContextOverrides {
        settlement_reference: Some(pq_ref),
        stage_idempotency_key: Some(None),
        ..ChainReadObservationContextOverrides::default()
    });
    let pq_params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::ChainPq),
        endpoint_ordinal: Some(ord0),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                expected_chain: Some(ChainIdentifier::ChainPq),
                operation: Some(ChainOperation::CurrentSettlementReference),
                observation_correlation_scope: Some(None),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
        ..ChainCallParamsOverrides::default()
    });

    let base_obs =
        build_chain_read_observation_context(ChainReadObservationContextOverrides::default());
    let base_params_ord1 = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::Base),
        endpoint_ordinal: Some(ord1),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                expected_chain: Some(ChainIdentifier::Base),
                operation: Some(ChainOperation::CurrentSettlementReference),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
        ..ChainCallParamsOverrides::default()
    });

    let subscriber = CaptureSubscriber::new();

    // Act
    let (pq_err, ord1_err) = tracing::subscriber::with_default(subscriber.clone(), || {
        tracing::callsite::rebuild_interest_cache();
        let e1 = poll_ready(call_chain(
            &deps,
            pq_params,
            build_chain_call_payload(
                ChainInvocationEnvelope::Fresh(Box::new(
                    ChainCallInput::CurrentSettlementReference {
                        target_tier: SettlementTierIdentifier::Soft,
                    },
                )),
                ChainCallPayloadOverrides {
                    observation_context: Some(pq_obs),
                },
            ),
        ))
        .expect_err("unconfigured ChainPq must be refused");
        let e2 = poll_ready(call_chain(
            &deps,
            base_params_ord1,
            build_chain_call_payload(
                ChainInvocationEnvelope::Fresh(Box::new(
                    ChainCallInput::CurrentSettlementReference {
                        target_tier: SettlementTierIdentifier::Soft,
                    },
                )),
                ChainCallPayloadOverrides {
                    observation_context: Some(base_obs),
                },
            ),
        ))
        .expect_err("out-of-range Base[1] must be refused");
        (e1, e2)
    });

    // Assert
    assert_eq!(
        pq_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::UnselectedMember {
                member: None,
                operation: ChainOperation::CurrentSettlementReference,
                identifier: ChainIdentifier::ChainPq,
                recovered_input: None,
            },
            observation_context: Some(pq_obs),
        })
    );
    assert_eq!(
        ord1_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::UnselectedMember {
                member: None,
                operation: ChainOperation::CurrentSettlementReference,
                identifier: ChainIdentifier::Base,
                recovered_input: None,
            },
            observation_context: Some(base_obs),
        })
    );
    let spans = subscriber
        .spans
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let events = subscriber
        .events
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    assert!(spans.iter().any(|s| {
        s.target == CHAIN_CALL_SPAN_TARGET
            && s.fields.strings.get("chain_identifier").map(String::as_str)
                == Some(ChainIdentifier::ChainPq.name())
            && s.fields.u64s.get("endpoint_ordinal") == Some(&0_u64)
            && s.fields.bools.contains_key("has_stage_idempotency_key")
    }));
    assert!(events.iter().any(|e| {
        e.target == CHAIN_CALL_SPAN_TARGET
            && e.level == tracing::Level::WARN
            && e.fields.strings.get("outcome").map(String::as_str) == Some("err")
            && e.fields.u64s.contains_key("duration_micros")
    }));
} // call_chain_refuses_unselected_chain_or_endpoint_and_emits_telemetry

/// Covers: XA-06, BRANCH-CALL-PRE-FOLD-SERVICE-DECLARATION-OPERATION-REFUSED
/// Contract: call_chain refuses ChainOperation::ReadServiceDeclaration at the post-admission boundary without invoking IChainPort::read_service_declaration.
/// Arrange: Base[0] deps and ChainCallParams selecting ChainOperation::ReadServiceDeclaration.
/// Act: invoke call_chain.
/// Assert: returns exact ValueRefusal ReceiptFormRefusal on TargetSettlementTier for ReadServiceDeclaration.
#[test]
fn call_chain_refuses_pre_fold_read_service_declaration() {
    // Arrange
    let deps = build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant);
    let obs = build_chain_read_observation_context(ChainReadObservationContextOverrides::default());
    let params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::Base),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                expected_chain: Some(ChainIdentifier::Base),
                operation: Some(ChainOperation::ReadServiceDeclaration),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
        input_forms: Some(ChainInputForms::ReadServiceDeclaration(
            build_read_service_declaration_input_forms(
                ReadServiceDeclarationInputFormsOverrides::default(),
            ),
        )),
        ..ChainCallParamsOverrides::default()
    });

    // Act
    let err = poll_ready(call_chain(
        &deps,
        params,
        build_chain_call_payload(
            ChainInvocationEnvelope::ResumeByKey,
            ChainCallPayloadOverrides {
                observation_context: Some(obs),
            },
        ),
    ))
    .expect_err("ReadServiceDeclaration must be refused post-admission");

    // Assert
    assert_eq!(
        err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ReceiptForm {
                member: Some(ChainIdentifier::Base),
                operation: ChainOperation::ReadServiceDeclaration,
                slot: ChainReceiptSlot::Input(ChainInputSlot::TargetSettlementTier),
                declaration_error: None,
                recovered_input: None,
            },
            observation_context: Some(obs),
        })
    );
} // call_chain_refuses_pre_fold_read_service_declaration

/// Covers: XA-06, BRANCH-CALL-RESUME-BY-KEY-REFUSED-ON-READ-ONLY-PORT
/// Contract: call_chain refuses ChainInvocationEnvelope::ResumeByKey on read-only chain-port without invoking IChainPort.
/// Arrange: Base[0] deps and CurrentSettlementReference params paired with ChainInvocationEnvelope::ResumeByKey.
/// Act: invoke call_chain.
/// Assert: returns exact ValueRefusal ReceiptFormRefusal on TargetSettlementTier.
#[test]
fn call_chain_refuses_resume_by_key_on_read_only_port() {
    // Arrange
    let deps = build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant);
    let obs = build_chain_read_observation_context(ChainReadObservationContextOverrides::default());
    let params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::Base),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                expected_chain: Some(ChainIdentifier::Base),
                operation: Some(ChainOperation::CurrentSettlementReference),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
        ..ChainCallParamsOverrides::default()
    });

    // Act
    let err = poll_ready(call_chain(
        &deps,
        params,
        build_chain_call_payload(
            ChainInvocationEnvelope::ResumeByKey,
            ChainCallPayloadOverrides {
                observation_context: Some(obs),
            },
        ),
    ))
    .expect_err("ResumeByKey must be refused on read-only chain-port");

    // Assert
    assert_eq!(
        err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ReceiptForm {
                member: Some(ChainIdentifier::Base),
                operation: ChainOperation::CurrentSettlementReference,
                slot: ChainReceiptSlot::Input(ChainInputSlot::TargetSettlementTier),
                declaration_error: None,
                recovered_input: None,
            },
            observation_context: Some(obs),
        })
    );
} // call_chain_refuses_resume_by_key_on_read_only_port

/// Covers: XA-06, BRANCH-CALL-OPERATION-OR-RECEIVED-FORM-DESCRIPTOR-MISMATCH
/// Contract: call_chain refuses mismatched input operation, mismatched correlation scope, mismatched observation chain, and unaligned received product form descriptors ahead of accept_chain and decoding.
/// Arrange: Base[0] deps with (1) input operation disagreeing with plan_params, (2) missing stage_idempotency_key when observation_correlation_scope is Some(StageExecution), and (3) EvaluateAuthorization input_forms disagreeing with received principal width.
/// Act: invoke call_chain on all three mismatched fixtures.
/// Assert: each returns exact ValueRefusal ReceiptFormRefusal on the input's primary_input_slot.
#[test]
fn call_chain_refuses_operation_correlation_and_received_descriptor_mismatches() {
    // Arrange
    let deps = build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant);
    let obs = build_chain_read_observation_context(ChainReadObservationContextOverrides::default());
    let plan_curr = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        expected_chain: Some(ChainIdentifier::Base),
        operation: Some(ChainOperation::CurrentSettlementReference),
        observation_correlation_scope: Some(Some(ExecutionIdempotencyScopeKind::StageExecution)),
        ..ChainStagePlanParamsOverrides::default()
    });

    // 1. Input operation disagrees with plan
    let op_mismatch_params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::Base),
        plan_params: Some(plan_curr.clone()),
        ..ChainCallParamsOverrides::default()
    });
    let uncorrelated_obs =
        build_chain_read_observation_context(ChainReadObservationContextOverrides {
            stage_idempotency_key: Some(None),
            ..ChainReadObservationContextOverrides::default()
        });
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let correlated_obs =
        build_chain_read_observation_context(ChainReadObservationContextOverrides {
            stage_idempotency_key: Some(Some(stage_key)),
            ..ChainReadObservationContextOverrides::default()
        });
    let auth_params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::Base),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                expected_chain: Some(ChainIdentifier::Base),
                operation: Some(ChainOperation::EvaluateAuthorization),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
        input_forms: Some(ChainInputForms::EvaluateAuthorization(
            build_evaluate_authorization_input_forms(EvaluateAuthorizationInputFormsOverrides {
                chain_identifier: Some(ChainIdentifier::Base),
                principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                deployment_id_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
                ..EvaluateAuthorizationInputFormsOverrides::default()
            }),
        )),
        ..ChainCallParamsOverrides::default()
    });

    // Act
    let op_mismatch_err = poll_ready(call_chain(
        &deps,
        op_mismatch_params,
        build_chain_call_payload(
            ChainInvocationEnvelope::Fresh(Box::new(ChainCallInput::InspectReferenceTier {
                checkpoint: *obs.settlement_reference(),
                observed_now_unix_seconds: 1_700_000_060,
            })),
            ChainCallPayloadOverrides {
                observation_context: Some(obs),
            },
        ),
    ))
    .expect_err("operation mismatch must be refused");
    let corr_err = poll_ready(call_chain(
        &deps,
        build_chain_call_params(ChainCallParamsOverrides {
            identifier: Some(ChainIdentifier::Base),
            plan_params: Some(plan_curr),
            ..ChainCallParamsOverrides::default()
        }),
        build_chain_call_payload(
            ChainInvocationEnvelope::Fresh(Box::new(ChainCallInput::CurrentSettlementReference {
                target_tier: SettlementTierIdentifier::Soft,
            })),
            ChainCallPayloadOverrides {
                observation_context: Some(uncorrelated_obs),
            },
        ),
    ))
    .expect_err("missing correlation key must be refused");
    let desc_err = poll_ready(call_chain(
        &deps,
        auth_params,
        build_chain_call_payload(
            ChainInvocationEnvelope::Fresh(Box::new(ChainCallInput::EvaluateAuthorization {
                reference: *correlated_obs.settlement_reference(),
                attempt_context: crate::ledger_views::build_attempt_context(
                    crate::ledger_views::AttemptContextOverrides::default(),
                ),
            })),
            ChainCallPayloadOverrides {
                observation_context: Some(correlated_obs),
            },
        ),
    ))
    .expect_err("received principal form mismatch must be refused");

    // Assert
    assert_eq!(
        op_mismatch_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ReceiptForm {
                member: Some(ChainIdentifier::Base),
                operation: ChainOperation::CurrentSettlementReference,
                slot: ChainReceiptSlot::Input(ChainInputSlot::ReferenceCheckpoint),
                declaration_error: None,
                recovered_input: None,
            },
            observation_context: Some(obs),
        })
    );
    assert_eq!(
        corr_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ReceiptForm {
                member: Some(ChainIdentifier::Base),
                operation: ChainOperation::CurrentSettlementReference,
                slot: ChainReceiptSlot::Input(ChainInputSlot::TargetSettlementTier),
                declaration_error: None,
                recovered_input: None,
            },
            observation_context: Some(uncorrelated_obs),
        })
    );
    assert_eq!(
        desc_err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ReceiptForm {
                member: Some(ChainIdentifier::Base),
                operation: ChainOperation::EvaluateAuthorization,
                slot: ChainReceiptSlot::Input(ChainInputSlot::SingleAttemptContext),
                declaration_error: None,
                recovered_input: None,
            },
            observation_context: Some(correlated_obs),
        })
    );
} // call_chain_refuses_operation_correlation_and_received_descriptor_mismatches

/// Covers: LC-07, LC-10, LC-13, XA-06, BRANCH-CALL-BORROWED-SINGLE-USE-INSPECTION-REFUSED
/// Contract: call_chain refuses a SecretCustodyClass::MemoryOnly SignedIntentProduct on public EstimateFeeAndResources ahead of accept_chain without consuming custody.
/// Arrange: Base[0] deps and a SignedIntentProduct backed by a SecretCustodyClass::MemoryOnly SecretWrapper.
/// Act: invoke call_chain with ResourceEstimationTarget::SignedIntentBorrow.
/// Assert: returns exact ValueRefusal ReceiptFormRefusal on ResourceEstimationTarget while leaving the borrowed SignedIntentProduct unconsumed.
#[test]
fn call_chain_refuses_memory_only_borrowed_single_use_wrapper() {
    // Arrange
    let deps = build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant);
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let obs = build_chain_read_observation_context(ChainReadObservationContextOverrides {
        stage_idempotency_key: Some(Some(stage_key)),
        ..ChainReadObservationContextOverrides::default()
    });
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![0x77_u8; 32]),
    });
    let custody = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    });
    let secret_intent = build_signed_intent_product_from_custody(SignedIntentProductOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        custody: Some(custody),
    });
    let target_form =
        ResourceEstimationInputForm::BorrowedSignedIntent(SignedIntentFormDescriptor::EvmEip712);
    let params = build_chain_call_params(ChainCallParamsOverrides {
        identifier: Some(ChainIdentifier::Base),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                expected_chain: Some(ChainIdentifier::Base),
                operation: Some(ChainOperation::EstimateFeeAndResources),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
        input_forms: Some(ChainInputForms::EstimateFeeAndResources(
            build_estimate_fee_and_resources_input_forms(
                EstimateFeeAndResourcesInputFormsOverrides {
                    chain_identifier: Some(ChainIdentifier::Base),
                    target_form: Some(target_form),
                    includes_sponsorship_evaluation: Some(false),
                    ..EstimateFeeAndResourcesInputFormsOverrides::default()
                },
            ),
        )),
        ..ChainCallParamsOverrides::default()
    });

    // Act
    let err = poll_ready(call_chain(
        &deps,
        params,
        build_chain_call_payload(
            ChainInvocationEnvelope::Fresh(Box::new(ChainCallInput::EstimateFeeAndResources {
                input_form: target_form,
                is_priced_settlement: false,
                reference: *obs.settlement_reference(),
                target: ResourceEstimationTarget::SignedIntentBorrow {
                    signed_intent: &secret_intent,
                },
            })),
            ChainCallPayloadOverrides {
                observation_context: Some(obs),
            },
        ),
    ))
    .expect_err("MemoryOnly single-use wrapper must be refused");

    // Assert
    assert_eq!(
        err,
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::ReceiptForm {
                member: Some(ChainIdentifier::Base),
                operation: ChainOperation::EstimateFeeAndResources,
                slot: ChainReceiptSlot::Input(ChainInputSlot::ResourceEstimationTarget),
                declaration_error: None,
                recovered_input: None,
            },
            observation_context: Some(obs),
        })
    );
    assert_eq!(
        secret_intent.form_descriptor(),
        SignedIntentFormDescriptor::EvmEip712
    );
} // call_chain_refuses_memory_only_borrowed_single_use_wrapper
