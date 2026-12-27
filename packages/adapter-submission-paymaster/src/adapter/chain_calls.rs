//! Inner-family `chain-port` (`call_chain`) helpers for settlement-reference checks and account `IntentNonce` verification in [`super::invoke`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use chain_forms_port::declaration::ChainIdentityFormDescriptor;
use chain_port::call::{
    ChainCallInput, ChainCallOutput, ChainCallParams, ChainCallPayload, ChainInvocationEnvelope,
    call_chain,
};
use chain_port::declaration::{
    ChainInputForms, ChainMemberDeclaration, ChainOperation, ChainStagePlanParams,
    ChainStagePlanParamsConstructorParams, CurrentSettlementReferenceInputForms,
    ReadAccountAndEnvelopeKeysInputForms,
};
use chain_port::error::{ChainDisposition, ChainError};
use chain_port::ledger_views::{
    ChainIdentifier, ChainPqMultiRootHeaderParams, ChainReadObservationContext,
    ChainReadObservationContextConstructorParams, SettlementHeaderRoots,
    SettlementHeaderRootsConstructorParams, SettlementReference,
    SettlementReferenceConstructorParams,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainNamespace, SignedIntentProduct};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor,
};
use submission_port::declaration::{
    SubmissionDeduplicationKey, SubmissionFundingMode, SubmissionOperationKind,
    SubmissionPlanParameters,
};
use submission_port::error::{SubmissionError, ValueRefusalRecoveryAction};
use tracing::Instrument;

use crate::error::{
    PaymasterFromChainErrorParams, PaymasterSponsorshipPolicyFault, PaymasterSubmissionError,
    PaymasterSubmissionErrorKind,
};

use super::interface::PaymasterSubmissionAdapter;
use super::telemetry::{emit_error_event, make_pre_effect_err, make_value_refusal_err};

fn lift_chain_error(
    operation: SubmissionOperationKind,
    source: ChainError,
    unconsumed_signed_intent: Option<SignedIntentProduct>,
) -> SubmissionError {
    match PaymasterSubmissionError::from_chain_error(PaymasterFromChainErrorParams {
        operation,
        source,
        unconsumed_signed_intent,
    }) {
        Ok(err) => {
            emit_error_event(
                err.disposition(),
                err.recovery_action(),
                err.category(),
                "inner_chain_error",
            );
            err.into_submission_error()
        }
        Err(build_err) => {
            let recovered = build_err.into_unconsumed_signed_intent();
            make_pre_effect_err(operation, recovered, "chain_error_lift_failed")
        }
    }
}

fn build_chain_plan(
    decl: &ChainMemberDeclaration,
    operation: ChainOperation,
    min_tier: SettlementTierIdentifier,
) -> Option<ChainStagePlanParams> {
    let chain = decl.identifier();
    let release_form = match chain {
        ChainIdentifier::Base => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainIdentifier::ChainPq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    };
    ChainStagePlanParams::try_new(ChainStagePlanParamsConstructorParams {
        operation,
        expected_chain: chain,
        expected_chain_forms: chain.chain_forms_identifier(),
        required_access_scope: decl.access_scope().clone(),
        release_compatibility_form: release_form,
        minimum_settlement_tier: min_tier,
        is_priced_deployment: false,
        observation_correlation_scope: None,
        expected_hash_card_form: None,
        expected_content_terms_form: None,
        expected_verifier_form: None,
        expected_payment_asset_form: None,
        expected_archive_envelope_form: None,
    })
    .ok()
}

fn build_baseline_settlement_reference(
    chain_id: ChainIdentifier,
    chain_id_number: u64,
    tier: SettlementTierIdentifier,
    now_unix_seconds: u64,
) -> Option<SettlementReference> {
    let header_roots = match chain_id {
        ChainIdentifier::Base => {
            SettlementHeaderRoots::try_new(SettlementHeaderRootsConstructorParams::BaseEvm {
                block_hash: [0x01_u8; 32],
                state_root: [0x02_u8; 32],
            })
            .ok()?
        }
        ChainIdentifier::ChainPq => SettlementHeaderRoots::try_new(
            SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(Box::new(
                ChainPqMultiRootHeaderParams {
                    block_hash: [0x01_u8; 64],
                    state_root_64b: [0x02_u8; 64],
                    ancestry_mmr_root_64b: [0x03_u8; 64],
                    receipts_root_64b: [0x04_u8; 64],
                    tx_envelope_root_64b: [0x05_u8; 64],
                    witness_root_64b: [0x06_u8; 64],
                    validators_hash_64b: [0x07_u8; 64],
                    next_validators_hash_64b: [0x08_u8; 64],
                },
            )),
        )
        .ok()?,
    };
    SettlementReference::try_new(SettlementReferenceConstructorParams {
        chain_identifier: chain_id,
        chain_id_number,
        block_height: 1,
        settlement_tier: tier,
        block_timestamp_unix_seconds: now_unix_seconds.max(1),
        header_roots,
    })
    .ok()
}

fn build_observation_context(
    reference: SettlementReference,
    now_unix_millis: u64,
    stage_key: StageIdempotencyKey,
) -> Option<ChainReadObservationContext> {
    let min_millis = reference
        .block_timestamp_unix_seconds()
        .saturating_mul(1_000)
        .max(1);
    ChainReadObservationContext::try_new(ChainReadObservationContextConstructorParams {
        settlement_reference: reference,
        observed_at_unix_millis: now_unix_millis.max(min_millis),
        stage_idempotency_key: Some(stage_key),
        fencing_token: None,
        input_fingerprint: None,
    })
    .ok()
}

/// Queries the bound `chain-port` endpoint for the current settlement reference inside a child `tracing` span.
pub(super) async fn query_chain_settlement_reference(
    adapter: &PaymasterSubmissionAdapter,
    operation: SubmissionOperationKind,
    stage_key: StageIdempotencyKey,
    plan_params: &SubmissionPlanParameters,
    now_unix_millis: u64,
    signed_intent: Option<SignedIntentProduct>,
) -> Result<(SettlementReference, Option<SignedIntentProduct>), SubmissionError> {
    let namespace = plan_params.target_chain_id().namespace();
    let Some(&chain_id) = adapter.chain_identifiers.get(&namespace) else {
        return Err(make_value_refusal_err(
            operation,
            PaymasterSubmissionErrorKind::SponsorshipPolicy {
                fault: PaymasterSponsorshipPolicyFault::ChainNamespaceUnsupported,
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: Some(plan_params.payment_class()),
                action_kind: None,
                chain_namespace: Some(namespace),
            },
            ValueRefusalRecoveryAction::CorrectInputAndRetry,
            signed_intent,
            "chain_identifier_missing",
        ));
    };

    let target_tier = plan_params.minimum_confirmation_tier();
    let chain_id_number = adapter
        .deps
        .chain
        .endpoint_declaration(chain_id, adapter.chain_endpoint_ordinal)
        .map_or_else(
            || plan_params.target_chain_id().chain_id(),
            |d| d.service_capabilities().caip2_chain_id().chain_id(),
        );
    let Some(baseline_ref) = build_baseline_settlement_reference(
        chain_id,
        chain_id_number,
        target_tier,
        now_unix_millis / 1_000_u64,
    ) else {
        return Err(make_pre_effect_err(
            operation,
            signed_intent,
            "chain_baseline_ref_failed",
        ));
    };
    let Some(obs_ctx) = build_observation_context(baseline_ref, now_unix_millis, stage_key) else {
        return Err(make_pre_effect_err(
            operation,
            signed_intent,
            "chain_obs_context_failed",
        ));
    };
    let chain_plan = match adapter
        .deps
        .chain
        .endpoint_declaration(chain_id, adapter.chain_endpoint_ordinal)
        .and_then(|decl| {
            build_chain_plan(
                decl,
                ChainOperation::CurrentSettlementReference,
                target_tier,
            )
        }) {
        Some(plan) => plan,
        None => {
            // Endpoint is not registered in ChainCallDeps; build a minimal scope and let call_chain fail closed with UnselectedIdentifier.
            match chain_id {
                ChainIdentifier::Base => {
                    let Some(caip2) = protocol_products::intent_and_voucher_forms::Eip155Caip2ChainId::try_new(
                        protocol_products::intent_and_voucher_forms::Eip155Caip2ChainIdConstructorParams {
                            chain_id: chain_id_number,
                        },
                    )
                    .ok() else {
                        return Err(make_pre_effect_err(operation, signed_intent, "chain_caip2_failed"));
                    };
                    chain_port::declaration::ChainStagePlanParams::from_validated(
                        chain_port::declaration::ValidatedChainStagePlanParams {
                            chain_binding: chain_port::declaration::ValidatedChainStagePlanBinding::Base {
                                operation_scope: chain_port::declaration::VerifiedBaseOperationScope::from_validated(
                                    chain_port::declaration::ValidatedBaseOperationScopeParams {
                                        caip2_chain_id: caip2,
                                        allowlisted_contracts: None,
                                        operation_and_scope: chain_port::declaration::ValidatedOperationIncludedScope::NoNamespacesArchiveDisallowed {
                                            target_operation: chain_port::declaration::NonArchiveChainOperation::CurrentSettlementReference,
                                            additional_operations: std::collections::BTreeSet::new(),
                                        },
                                    },
                                ),
                                pricing_and_hash_card: chain_port::declaration::ValidatedBaseStagePricingAndHashCard::Unpriced {
                                    minimum_tier: target_tier,
                                    expected_hash_card_form: None,
                                },
                                expected_verifier_form: None,
                                expected_archive_envelope_form: None,
                            },
                            expected_content_terms_form: None,
                            expected_payment_asset_form: None,
                            observation_correlation_scope: None,
                        },
                    )
                }
                ChainIdentifier::ChainPq => {
                    let Some(caip2) = protocol_products::intent_and_voucher_forms::ChainPqCaip2ChainId::try_new(
                        protocol_products::intent_and_voucher_forms::ChainPqCaip2ChainIdConstructorParams {
                            chain_id: chain_id_number,
                        },
                    )
                    .ok() else {
                        return Err(make_pre_effect_err(operation, signed_intent, "chain_caip2_failed"));
                    };
                    chain_port::declaration::ChainStagePlanParams::from_validated(
                        chain_port::declaration::ValidatedChainStagePlanParams {
                            chain_binding: chain_port::declaration::ValidatedChainStagePlanBinding::ChainPq {
                                operation_scope: chain_port::declaration::VerifiedChainPqOperationScope::from_validated(
                                    chain_port::declaration::ValidatedChainPqOperationScopeParams {
                                        caip2_chain_id: caip2,
                                        allowlisted_contracts: None,
                                        operation_and_scope: chain_port::declaration::ValidatedOperationIncludedScope::NoNamespacesArchiveDisallowed {
                                            target_operation: chain_port::declaration::NonArchiveChainOperation::CurrentSettlementReference,
                                            additional_operations: std::collections::BTreeSet::new(),
                                        },
                                    },
                                ),
                                release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                                pricing_and_hash_card: chain_port::declaration::ValidatedChainPqStagePricingAndHashCard::UnpricedCatalog {
                                    minimum_tier: target_tier,
                                    expected_hash_card_form: None,
                                },
                                expected_verifier_form: None,
                                expected_archive_envelope_form: None,
                            },
                            expected_content_terms_form: None,
                            expected_payment_asset_form: None,
                            observation_correlation_scope: None,
                        },
                    )
                }
            }
        }
    };

    let chain_span = tracing::info_span!(
        target: "adapter_submission_paymaster::adapter",
        "adapter_submission_paymaster.inner_chain",
        inner_family = "chain"
    );
    let call_res = call_chain(
        &adapter.deps.chain,
        ChainCallParams {
            identifier: chain_id,
            endpoint_ordinal: adapter.chain_endpoint_ordinal,
            plan_params: chain_plan,
            input_forms: ChainInputForms::CurrentSettlementReference(
                CurrentSettlementReferenceInputForms {
                    chain_identifier: chain_id,
                    word_layout: chain_id.word_layout(),
                    target_settlement_tier: target_tier,
                },
            ),
        },
        ChainCallPayload {
            observation_context: obs_ctx,
            envelope: ChainInvocationEnvelope::Fresh(Box::new(
                ChainCallInput::CurrentSettlementReference { target_tier },
            )),
        },
    )
    .instrument(chain_span)
    .await;

    match call_res {
        Ok(ChainCallOutput::CurrentSettlementReference(out)) => Ok((out.reference, signed_intent)),
        Ok(_) => Err(make_pre_effect_err(
            operation,
            signed_intent,
            "chain_unexpected_output",
        )),
        Err(chain_err) => Err(lift_chain_error(operation, chain_err, signed_intent)),
    }
}

/// Checks account `IntentNonce` state via `call_chain` (`CurrentSettlementReference` + `ReadAccountAndEnvelopeKeys`) inside a child `tracing` span (`X33@v3`).
pub(super) async fn check_chain_account_nonce_state(
    adapter: &PaymasterSubmissionAdapter,
    operation: SubmissionOperationKind,
    stage_key: StageIdempotencyKey,
    plan_params: &SubmissionPlanParameters,
    dedup_key: &SubmissionDeduplicationKey,
    now_unix_millis: u64,
    signed_intent: SignedIntentProduct,
) -> Result<SignedIntentProduct, SubmissionError> {
    let (head_ref, recovered) = query_chain_settlement_reference(
        adapter,
        operation,
        stage_key,
        plan_params,
        now_unix_millis,
        Some(signed_intent),
    )
    .await?;
    let Some(signed_intent) = recovered else {
        return Err(make_pre_effect_err(
            operation,
            None,
            "intent_missing_after_chain",
        ));
    };

    let namespace = plan_params.target_chain_id().namespace();
    let Some(&chain_id) = adapter.chain_identifiers.get(&namespace) else {
        return Ok(signed_intent);
    };
    let Some(decl) = adapter
        .deps
        .chain
        .endpoint_declaration(chain_id, adapter.chain_endpoint_ordinal)
    else {
        return Ok(signed_intent);
    };
    let Some(acct_plan) = build_chain_plan(
        decl,
        ChainOperation::ReadAccountAndEnvelopeKeys,
        head_ref.settlement_tier(),
    ) else {
        return Ok(signed_intent);
    };
    let Some(obs_ctx) = build_observation_context(head_ref, now_unix_millis, stage_key) else {
        return Ok(signed_intent);
    };
    let (identity_form, handshake_key_form, envelope_pk_form, pop_form) = match namespace {
        Caip2ChainNamespace::Eip155 => (
            ChainIdentityFormDescriptor::EvmBytes20,
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
        ),
        Caip2ChainNamespace::ChainPq => (
            ChainIdentityFormDescriptor::PqBytes64Native,
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
        ),
    };
    let acct_span = tracing::info_span!(
        target: "adapter_submission_paymaster::adapter",
        "adapter_submission_paymaster.inner_chain",
        inner_family = "chain"
    );
    let acct_res = call_chain(
        &adapter.deps.chain,
        ChainCallParams {
            identifier: chain_id,
            endpoint_ordinal: adapter.chain_endpoint_ordinal,
            plan_params: acct_plan,
            input_forms: ChainInputForms::ReadAccountAndEnvelopeKeys(
                ReadAccountAndEnvelopeKeysInputForms {
                    chain_identifier: chain_id,
                    identity_form,
                    account_principal_form: chain_id.principal_form(),
                    handshake_key_form,
                    pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                    envelope_public_key_form: envelope_pk_form,
                    pop_statement_form: pop_form,
                },
            ),
        },
        ChainCallPayload {
            observation_context: obs_ctx,
            envelope: ChainInvocationEnvelope::Fresh(Box::new(
                ChainCallInput::ReadAccountAndEnvelopeKeys {
                    suite_filter: None,
                    reference: head_ref,
                    account_principal: dedup_key.acting_identity().clone(),
                },
            )),
        },
    )
    .instrument(acct_span)
    .await;

    match acct_res {
        Ok(ChainCallOutput::ReadAccountAndEnvelopeKeys(acct_out)) => {
            if dedup_key.intent_nonce().counter()
                < acct_out.account_state.next_intent_nonce().counter()
            {
                return Err(make_value_refusal_err(
                    operation,
                    PaymasterSubmissionErrorKind::SponsorshipPolicy {
                        fault: PaymasterSponsorshipPolicyFault::IntentNonceReplayed,
                        funding_mode: SubmissionFundingMode::Sponsored,
                        payment_class: Some(plan_params.payment_class()),
                        action_kind: Some(dedup_key.action_kind()),
                        chain_namespace: Some(namespace),
                    },
                    ValueRefusalRecoveryAction::CorrectInputAndRetry,
                    Some(signed_intent),
                    "on_chain_intent_nonce_replayed",
                ));
            }
            Ok(signed_intent)
        }
        Ok(_) => Ok(signed_intent),
        Err(chain_err) => {
            // An unseeded/undeployed account on a healthy chain returns ValueRefusal with a MemberSource;
            // any pre-effect/transport/quorum/refusal-detail error fails closed.
            if chain_err.disposition() == ChainDisposition::ValueRefusal
                && chain_err.member_source().is_some()
            {
                return Ok(signed_intent);
            }
            Err(lift_chain_error(operation, chain_err, Some(signed_intent)))
        }
    }
}
